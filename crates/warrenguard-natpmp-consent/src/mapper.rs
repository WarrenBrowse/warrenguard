//! The lease half: which local sockets hold a consenting mapping, the refresh
//! loop that keeps each one alive through the in-tunnel transport, and what a
//! refusal costs.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};
use warrenguard_natpmp_client::{
    ForwardProtos, GatewayTransport, MappingSpec, NatPmpEvent, NatPmpFailureReason,
    RefreshLoopHandle, spawn_refresh_loop_via,
};

use crate::LocalPort;
use crate::path::{ConsentPath, Observations, SessionState, Shared};

/// Leases one mapper holds at most, whatever its configuration asks.
pub const MAX_LEASES: usize = 16;
/// How long the core waits for [`Authorizer::authorize`] or
/// [`Authorizer::still_owned`] before it takes the silence for a refusal.
pub const AUTHORIZER_TIMEOUT: Duration = Duration::from_secs(2);
/// Authoriser calls allowed in a burst; the bucket refills at
/// [`AUTHORIZE_PER_SECOND`].
pub const AUTHORIZE_BURST: u32 = 8;
/// Authoriser calls allowed per second once the burst is spent.
pub const AUTHORIZE_PER_SECOND: u32 = 2;
/// Leases started in any 60 s window at most (remaps on a new exit aside).
pub const LEASE_STARTS_PER_MINUTE: usize = 4;
/// Ports remembered as refused at most. Past it the one closest to the end
/// of its cooldown is dropped from the table but stays silent: its packets
/// are not reported again before the session changes.
const MAX_COOLDOWNS: usize = 256;
/// How long a port left aside by a rate limit waits before its next packet
/// is reported again.
const DEFER_FOR: Duration = Duration::from_secs(1);
/// Events queued for the deployer at most. A refusal past it is dropped and
/// counted; a lifecycle event waits for room.
const EVENT_CAPACITY: usize = 64;
/// Commands queued at most.
const COMMAND_CAPACITY: usize = 32;
/// Refresh-loop events queued for the mapper at most.
const LEASE_EVENT_CAPACITY: usize = 64;
/// How long a stopped refresh loop is given to end (it is bounded by the
/// client's own 750 ms release).
const LOOP_STOP_GRACE: Duration = Duration::from_secs(2);

/// What brought a port to the mapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Trigger {
    /// The datapath saw the first UDP packet of this source port.
    FirstPacket,
    /// The deployer asked for it ([`ConsentHandle::request`]).
    Requested,
}

/// The deployer's decision about a port: whether the socket bound on it may
/// hold a consenting mapping, and who holds it.
///
/// This is the whole consent decision: the exit rewrites the source of the
/// mapped socket for every destination because the request came from that
/// socket's port, and here the request comes from the core on the socket's
/// behalf. An implementation must therefore meet every requirement below; a
/// lax one hands a source-stable, linkable mapping to a socket that never
/// asked for one.
///
/// - **One holder, resolved at call time.** [`Self::authorize`] resolves,
///   when it is called, every UDP socket bound on the port, IPv4 and IPv6,
///   wildcard or specific, and refuses unless exactly one process holds it,
///   bound to the wildcard address or to the tunnel address. A shared port
///   (`SO_REUSEADDR`, `SO_REUSEPORT`, a specific bind beside a wildcard one)
///   is refused.
/// - **An identity a local process cannot forge.** The holder's executable
///   is identified by what the platform vouches for (a code signature, a
///   resolved executable path the process cannot rewrite, a package
///   identity), never by a process name or its arguments.
/// - **The owner names the socket.** [`Self::Owner`] carries the identity of
///   the socket itself, not only of its process, and [`Self::still_owned`]
///   answers `false` once that socket is closed, rebound, or joined by a
///   second holder. When the platform reports the socket's close, the
///   integrator calls [`ConsentHandle::release`] rather than waiting for the
///   next check.
/// - **Quick answers.** Both methods answer within a fraction of
///   [`AUTHORIZER_TIMEOUT`]. The core gives up on either after that long and
///   treats the silence as a refusal (or, for an existing lease, as the
///   owner gone).
pub trait Authorizer: Send + Sync + 'static {
    /// The identity of the socket's holder, kept for the life of the lease
    /// and handed back to [`Self::still_owned`].
    type Owner: Send + Sync + 'static;

    /// `Some(owner)` when the socket bound on `port` may have a mapping.
    fn authorize(
        &self,
        port: LocalPort,
        trigger: Trigger,
    ) -> impl Future<Output = Option<Self::Owner>> + Send;

    /// Whether `owner` still holds the socket on `port`, alone. Asked for
    /// every lease at each [`ConsentConfig::recheck_every`], and before a
    /// lease is mapped on a new exit; `false` ends the lease.
    fn still_owned(
        &self,
        port: LocalPort,
        owner: &Self::Owner,
    ) -> impl Future<Output = bool> + Send;
}

/// One unit of the deployer's port budget, held for the life of a lease and
/// given back when dropped.
pub trait EntitlementSlot: Send + Sync + 'static {
    /// The credential presented with the next request, asked once per
    /// refresh cycle so a rotated credential is picked up.
    fn credential(&self) -> Option<Vec<u8>>;

    /// The exit refused a request that presented this slot's credential.
    fn refused(&self);
}

/// The deployer's port budget.
pub trait SlotProvider: Send + Sync + 'static {
    /// The slot type.
    type Slot: EntitlementSlot;

    /// A free slot, or `None` when the budget is spent.
    fn acquire(&self) -> Option<Self::Slot>;
}

/// The mapper's limits and cadences. Start from [`ConsentConfig::default`]
/// and adjust with the `with_` methods; [`ConsentMapper::new`] checks it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ConsentConfig {
    /// Leases held at once, capped at [`MAX_LEASES`]. Default 2.
    pub max_leases: usize,
    /// Lifetime asked of the exit for each mapping, nonzero. Default 3600 s.
    pub lifetime_secs: u32,
    /// How often every lease's owner is confirmed, nonzero. Default 5 s.
    pub recheck_every: Duration,
    /// How long a refused port is left alone before its next packet is
    /// examined again. Default 60 s.
    pub refusal_cooldown: Duration,
}

impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            max_leases: 2,
            lifetime_secs: 3600,
            recheck_every: Duration::from_secs(5),
            refusal_cooldown: Duration::from_secs(60),
        }
    }
}

impl ConsentConfig {
    /// Sets [`Self::max_leases`].
    #[must_use]
    pub fn with_max_leases(mut self, max: usize) -> Self {
        self.max_leases = max;
        self
    }

    /// Sets [`Self::lifetime_secs`].
    #[must_use]
    pub fn with_lifetime_secs(mut self, secs: u32) -> Self {
        self.lifetime_secs = secs;
        self
    }

    /// Sets [`Self::recheck_every`].
    #[must_use]
    pub fn with_recheck_every(mut self, every: Duration) -> Self {
        self.recheck_every = every;
        self
    }

    /// Sets [`Self::refusal_cooldown`].
    #[must_use]
    pub fn with_refusal_cooldown(mut self, cooldown: Duration) -> Self {
        self.refusal_cooldown = cooldown;
        self
    }

    fn validated(mut self) -> Result<Self, ConfigError> {
        if self.recheck_every.is_zero() {
            return Err(ConfigError::ZeroRecheck);
        }
        if self.lifetime_secs == 0 {
            return Err(ConfigError::ZeroLifetime);
        }
        self.max_leases = self.max_leases.min(MAX_LEASES);
        Ok(self)
    }
}

/// A [`ConsentConfig`] the mapper cannot run with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ConfigError {
    /// `recheck_every` is zero.
    #[error("the ownership recheck interval must be nonzero")]
    ZeroRecheck,
    /// `lifetime_secs` is zero, which asks the exit to delete every mapping.
    #[error("the mapping lifetime must be nonzero")]
    ZeroLifetime,
}

/// Why a port got no mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusalReason {
    /// The [`Authorizer`] said no, or did not answer in time.
    NotAuthorized,
    /// [`ConsentConfig::max_leases`] leases are already held.
    LeaseCap,
    /// The [`SlotProvider`] had no slot left.
    NoEntitlement,
    /// No tunnel session is up.
    NoTunnel,
    /// Too many examinations or lease starts lately.
    RateLimited,
    /// The exit refused the request.
    ExitRefused,
    /// The exit did not answer.
    ExitUnanswered,
}

/// Why a mapping ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnmapReason {
    /// The socket's owner no longer holds it alone, or did not say in time.
    OwnerGone,
    /// The deployer released it, lowered the cap, or stopped the mapper.
    Released,
    /// The tunnel went down.
    TunnelDown,
    /// The exit refused a renewal.
    ExitRefused,
}

/// What the deployer hears from the mapper. `Mapped` and `Unmapped` are
/// never dropped; a `Refused` is sent only for a port the deployer asked
/// for, and dropped (counted) when the queue is full.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConsentEvent {
    /// `port` is mapped, on this exit, at `external_port`. Sent again with
    /// the new port when an exit change or a renewal moves it.
    Mapped {
        /// The local socket's port.
        port: LocalPort,
        /// The public port the exit granted.
        external_port: u16,
    },
    /// The mapping of `port` ended.
    Unmapped {
        /// The local socket's port.
        port: LocalPort,
        /// Why.
        reason: UnmapReason,
    },
    /// `port`, asked for through [`ConsentHandle::request`], got no mapping.
    Refused {
        /// The local socket's port.
        port: LocalPort,
        /// Why.
        reason: RefusalReason,
    },
}

// Ports are correlation handles: an event renders its kind and reason only.
impl std::fmt::Debug for ConsentEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Mapped { .. } => f.write_str("Mapped(..)"),
            Self::Unmapped { reason, .. } => write!(f, "Unmapped({reason:?})"),
            Self::Refused { reason, .. } => write!(f, "Refused({reason:?})"),
        }
    }
}

/// The mapper's counters. Counts only.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MapperCounters {
    /// Leases started.
    pub leases_started: u64,
    /// Refusals by the authoriser, timeouts included.
    pub not_authorized: u64,
    /// Refusals at the lease cap.
    pub lease_cap: u64,
    /// Refusals for want of a slot.
    pub no_entitlement: u64,
    /// Ports left aside by the examination or lease-start limits.
    pub rate_limited: u64,
    /// Refusals or failures at the exit.
    pub exit_refused: u64,
    /// Reports left alone because their port was cooling down.
    pub cooled_down: u64,
    /// Refusal events dropped because the deployer's queue was full.
    pub events_dropped: u64,
}

#[derive(Default)]
struct Counters {
    leases_started: AtomicU64,
    not_authorized: AtomicU64,
    lease_cap: AtomicU64,
    no_entitlement: AtomicU64,
    rate_limited: AtomicU64,
    exit_refused: AtomicU64,
    cooled_down: AtomicU64,
    events_dropped: AtomicU64,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// The command queue is full; the deployer may retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the consent mapper's command queue is full")]
pub struct HandleBusy;

enum Command {
    Request(LocalPort),
    Release(LocalPort),
    SetMaxLeases(usize),
}

/// The deployer's side of a running mapper. Dropping every clone stops the
/// mapper and releases every lease.
#[derive(Clone)]
pub struct ConsentHandle {
    commands: mpsc::Sender<Command>,
    counters: Arc<Counters>,
}

impl ConsentHandle {
    /// Asks for a consenting mapping of `port`, through the authoriser like a
    /// first packet would, but past any cooldown.
    ///
    /// # Errors
    ///
    /// [`HandleBusy`] when the command queue is full.
    pub fn request(&self, port: LocalPort) -> Result<(), HandleBusy> {
        self.send(Command::Request(port))
    }

    /// Releases the mapping of `port`, telling the exit. Call it as soon as
    /// the platform reports the socket closed.
    ///
    /// # Errors
    ///
    /// [`HandleBusy`] when the command queue is full.
    pub fn release(&self, port: LocalPort) -> Result<(), HandleBusy> {
        self.send(Command::Release(port))
    }

    /// Changes the lease cap (capped at [`MAX_LEASES`]). Leases above a
    /// lowered cap are released, the most recently started first.
    ///
    /// # Errors
    ///
    /// [`HandleBusy`] when the command queue is full.
    pub fn set_max_leases(&self, max: usize) -> Result<(), HandleBusy> {
        self.send(Command::SetMaxLeases(max))
    }

    /// The mapper's counters.
    #[must_use]
    pub fn counters(&self) -> MapperCounters {
        let c = &self.counters;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        MapperCounters {
            leases_started: get(&c.leases_started),
            not_authorized: get(&c.not_authorized),
            lease_cap: get(&c.lease_cap),
            no_entitlement: get(&c.no_entitlement),
            rate_limited: get(&c.rate_limited),
            exit_refused: get(&c.exit_refused),
            cooled_down: get(&c.cooled_down),
            events_dropped: get(&c.events_dropped),
        }
    }

    fn send(&self, command: Command) -> Result<(), HandleBusy> {
        self.commands.try_send(command).map_err(|_| HandleBusy)
    }
}

struct Lease<O, T> {
    owner: O,
    slot: Arc<T>,
    /// `None` only while the lease is being taken apart.
    handle: Option<RefreshLoopHandle>,
    generation: u64,
    /// Order of the lease's start, for releasing the newest first.
    started: u64,
    trigger: Trigger,
    external_port: Option<u16>,
    /// A `Mapped` was announced for this lease, on this exit or an earlier
    /// one: its end is announced too.
    announced: bool,
}

// A lease dropped any way at all (the mapper aborted, a tunnel down) stops
// its refresh loop: nothing renews a mapping no lease tracks.
impl<O, T> Drop for Lease<O, T> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.as_mut() {
            handle.cancel();
        }
    }
}

struct LeaseEvent {
    port: LocalPort,
    generation: u64,
    event: NatPmpEvent,
}

/// A token bucket over authoriser calls.
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Bucket {
    fn new() -> Self {
        Self {
            tokens: f64::from(AUTHORIZE_BURST),
            at: Instant::now(),
        }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.at).as_secs_f64() * f64::from(AUTHORIZE_PER_SECOND);
        self.tokens = (self.tokens + refill).min(f64::from(AUTHORIZE_BURST));
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// What [`ConsentMapper::new`] hands back: the mapper to spawn, the handle
/// to drive it, and its events.
pub type MapperParts<A, S> = (
    ConsentMapper<A, S>,
    ConsentHandle,
    mpsc::Receiver<ConsentEvent>,
);

/// Holds the consenting mappings of local sockets: one refresh loop per
/// lease over the in-tunnel transport, so the map, every renewal and the
/// delete leave from the mapped port itself.
pub struct ConsentMapper<A: Authorizer, S: SlotProvider> {
    config: ConsentConfig,
    shared: Arc<Shared>,
    transport: Arc<dyn GatewayTransport>,
    observations: Observations,
    authorizer: A,
    slots: S,
    commands: mpsc::Receiver<Command>,
    events: mpsc::Sender<ConsentEvent>,
    lease_tx: mpsc::Sender<LeaseEvent>,
    lease_rx: mpsc::Receiver<LeaseEvent>,
    released_tx: mpsc::Sender<LocalPort>,
    released_rx: mpsc::Receiver<LocalPort>,
    leases: HashMap<LocalPort, Lease<A::Owner, S::Slot>>,
    /// Ports whose delete is on its way; no new lease until it has gone.
    releasing: HashSet<LocalPort>,
    /// Ports asked for while their delete was on its way.
    requested_after_release: HashSet<LocalPort>,
    cooldowns: HashMap<LocalPort, Instant>,
    bucket: Bucket,
    recent_starts: VecDeque<Instant>,
    next_generation: u64,
    next_start: u64,
    counters: Arc<Counters>,
}

impl<A: Authorizer, S: SlotProvider> ConsentMapper<A, S> {
    /// A mapper on `path`, fed by its `observations`. Spawn [`Self::run`];
    /// keep the handle and read the events.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for a configuration it cannot run with.
    pub fn new(
        config: ConsentConfig,
        path: &ConsentPath,
        observations: Observations,
        authorizer: A,
        slots: S,
    ) -> Result<MapperParts<A, S>, ConfigError> {
        let config = config.validated()?;
        let (commands_tx, commands) = mpsc::channel(COMMAND_CAPACITY);
        let (events, events_rx) = mpsc::channel(EVENT_CAPACITY);
        let (lease_tx, lease_rx) = mpsc::channel(LEASE_EVENT_CAPACITY);
        let (released_tx, released_rx) = mpsc::channel(MAX_LEASES * 2);
        let counters = Arc::new(Counters::default());
        let mapper = Self {
            config,
            shared: Arc::clone(path.shared()),
            transport: path.transport(),
            observations,
            authorizer,
            slots,
            commands,
            events,
            lease_tx,
            lease_rx,
            released_tx,
            released_rx,
            leases: HashMap::new(),
            releasing: HashSet::new(),
            requested_after_release: HashSet::new(),
            cooldowns: HashMap::new(),
            bucket: Bucket::new(),
            recent_starts: VecDeque::new(),
            next_generation: 0,
            next_start: 0,
            counters: Arc::clone(&counters),
        };
        let handle = ConsentHandle {
            commands: commands_tx,
            counters,
        };
        Ok((mapper, handle, events_rx))
    }

    /// Runs until every [`ConsentHandle`] is dropped, then releases every
    /// lease.
    pub async fn run(mut self) {
        let mut session: watch::Receiver<SessionState> = self.shared.session();
        let mut state = *session.borrow_and_update();
        let mut recheck = tokio::time::interval_at(
            Instant::now() + self.config.recheck_every,
            self.config.recheck_every,
        );
        recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                changed = session.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let new = *session.borrow_and_update();
                    self.on_session(state, new).await;
                    state = new;
                }
                Some(port) = self.released_rx.recv() => self.on_released(port).await,
                Some(event) = self.lease_rx.recv() => self.on_lease_event(event).await,
                command = self.commands.recv() => match command {
                    None => break,
                    Some(command) => self.on_command(command).await,
                },
                Some(port) = self.observations.next() => {
                    if self.shared.is_up() {
                        self.consider(port, Trigger::FirstPacket).await;
                    } else {
                        self.shared.forget_port(port);
                    }
                }
                _ = recheck.tick() => self.recheck().await,
            }
        }
        let mut ports: Vec<(u64, LocalPort)> =
            self.leases.iter().map(|(p, l)| (l.started, *p)).collect();
        ports.sort_unstable_by(|a, b| b.cmp(a));
        for (_, port) in ports {
            self.release(port, UnmapReason::Released).await;
        }
    }

    async fn on_session(&mut self, old: SessionState, new: SessionState) {
        if !new.up {
            let ports: Vec<LocalPort> = self.leases.keys().copied().collect();
            for port in ports {
                // Dropping the lease stops its loop; the exit forgets the
                // mapping with the session.
                self.leases.remove(&port);
                self.lifecycle(ConsentEvent::Unmapped {
                    port,
                    reason: UnmapReason::TunnelDown,
                })
                .await;
            }
            return;
        }
        if old.up && new.epoch != old.epoch {
            self.remap_all().await;
        }
    }

    /// A new exit: every lease whose owner still holds its socket asks it
    /// afresh, with a server-picked port, so no public port follows the user
    /// from exit to exit. A lease whose owner left is dropped without a
    /// word to the new exit, which never mapped it.
    async fn remap_all(&mut self) {
        let ports: Vec<LocalPort> = self.leases.keys().copied().collect();
        for port in ports {
            let owned = match self.leases.get(&port) {
                Some(lease) => self.owner_holds(port, &lease.owner).await,
                None => continue,
            };
            if !owned {
                self.leases.remove(&port);
                self.shared.forget_port(port);
                self.lifecycle(ConsentEvent::Unmapped {
                    port,
                    reason: UnmapReason::OwnerGone,
                })
                .await;
                continue;
            }
            let Some(lease) = self.leases.get_mut(&port) else {
                continue;
            };
            if let Some(mut handle) = lease.handle.take() {
                stop_loop(&mut handle).await;
            }
            let generation = self.next_generation;
            self.next_generation += 1;
            let slot = Arc::clone(&lease.slot);
            let handle = spawn_loop(
                &self.transport,
                &self.lease_tx,
                self.config.lifetime_secs,
                port,
                slot,
                generation,
            );
            if let Some(lease) = self.leases.get_mut(&port) {
                lease.handle = Some(handle);
                lease.generation = generation;
                lease.external_port = None;
            }
        }
    }

    async fn on_command(&mut self, command: Command) {
        match command {
            Command::Request(port) => {
                if self.shared.is_up() {
                    self.consider(port, Trigger::Requested).await;
                } else {
                    self.refuse(port, Trigger::Requested, RefusalReason::NoTunnel);
                }
            }
            Command::Release(port) => {
                self.requested_after_release.remove(&port);
                self.release(port, UnmapReason::Released).await;
            }
            Command::SetMaxLeases(max) => {
                self.config.max_leases = max.min(MAX_LEASES);
                while self.leases.len() > self.config.max_leases {
                    let newest = self
                        .leases
                        .iter()
                        .max_by_key(|(_, lease)| lease.started)
                        .map(|(port, _)| *port);
                    let Some(port) = newest else {
                        break;
                    };
                    self.release(port, UnmapReason::Released).await;
                }
            }
        }
    }

    async fn consider(&mut self, port: LocalPort, trigger: Trigger) {
        if self.leases.contains_key(&port) {
            return;
        }
        if self.releasing.contains(&port) {
            if trigger == Trigger::Requested {
                self.requested_after_release.insert(port);
            }
            return;
        }
        let now = Instant::now();
        if trigger == Trigger::FirstPacket
            && self.cooldowns.get(&port).is_some_and(|until| *until > now)
        {
            bump(&self.counters.cooled_down);
            return;
        }
        if self.leases.len() >= self.config.max_leases {
            self.refuse(port, trigger, RefusalReason::LeaseCap);
            return;
        }
        while self
            .recent_starts
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60))
        {
            self.recent_starts.pop_front();
        }
        if self.recent_starts.len() >= LEASE_STARTS_PER_MINUTE || !self.bucket.take() {
            self.defer(port, trigger);
            return;
        }
        let owner =
            tokio::time::timeout(AUTHORIZER_TIMEOUT, self.authorizer.authorize(port, trigger))
                .await
                .ok()
                .flatten();
        let Some(owner) = owner else {
            self.refuse(port, trigger, RefusalReason::NotAuthorized);
            return;
        };
        if !self.shared.is_up() {
            self.shared.forget_port(port);
            return;
        }
        let Some(slot) = self.slots.acquire() else {
            self.refuse(port, trigger, RefusalReason::NoEntitlement);
            return;
        };
        let slot = Arc::new(slot);
        let generation = self.next_generation;
        self.next_generation += 1;
        let handle = spawn_loop(
            &self.transport,
            &self.lease_tx,
            self.config.lifetime_secs,
            port,
            Arc::clone(&slot),
            generation,
        );
        self.cooldowns.remove(&port);
        self.recent_starts.push_back(now);
        let started = self.next_start;
        self.next_start += 1;
        self.leases.insert(
            port,
            Lease {
                owner,
                slot,
                handle: Some(handle),
                generation,
                started,
                trigger,
                external_port: None,
                announced: false,
            },
        );
        bump(&self.counters.leases_started);
    }

    async fn on_lease_event(
        &mut self,
        LeaseEvent {
            port,
            generation,
            event,
        }: LeaseEvent,
    ) {
        let Some(lease) = self.leases.get_mut(&port) else {
            return;
        };
        if lease.generation != generation {
            return;
        }
        match event {
            NatPmpEvent::Mapped { external_port, .. }
            | NatPmpEvent::Renewed { external_port, .. } => {
                if lease.external_port != Some(external_port) {
                    lease.external_port = Some(external_port);
                    lease.announced = true;
                    self.lifecycle(ConsentEvent::Mapped {
                        port,
                        external_port,
                    })
                    .await;
                }
            }
            NatPmpEvent::Failed { reason, .. } => {
                let Some(lease) = self.leases.remove(&port) else {
                    return;
                };
                if matches!(
                    reason,
                    NatPmpFailureReason::NotAuthorized | NatPmpFailureReason::OutOfResources
                ) {
                    lease.slot.refused();
                }
                bump(&self.counters.exit_refused);
                tracing::debug!(?reason, "consent mapping refused by the exit");
                let (was_mapped, trigger) = (lease.announced, lease.trigger);
                drop(lease);
                self.cool(port, self.config.refusal_cooldown);
                if was_mapped {
                    self.lifecycle(ConsentEvent::Unmapped {
                        port,
                        reason: UnmapReason::ExitRefused,
                    })
                    .await;
                } else if trigger == Trigger::Requested {
                    let reason = if reason == NatPmpFailureReason::Other {
                        RefusalReason::ExitUnanswered
                    } else {
                        RefusalReason::ExitRefused
                    };
                    self.emit_refusal(ConsentEvent::Refused { port, reason });
                }
            }
            NatPmpEvent::RateLimited { .. } | NatPmpEvent::Cancelled => {}
        }
    }

    async fn recheck(&mut self) {
        self.purge_cooldowns();
        let ports: Vec<LocalPort> = self.leases.keys().copied().collect();
        for port in ports {
            let owned = match self.leases.get(&port) {
                Some(lease) => self.owner_holds(port, &lease.owner).await,
                None => continue,
            };
            if !owned {
                self.release(port, UnmapReason::OwnerGone).await;
            }
        }
    }

    async fn owner_holds(&self, port: LocalPort, owner: &A::Owner) -> bool {
        tokio::time::timeout(AUTHORIZER_TIMEOUT, self.authorizer.still_owned(port, owner))
            .await
            .unwrap_or(false)
    }

    /// Ends `port`'s lease: the exit is told from the mapped port, then the
    /// slot is given back. Until the delete has gone, no new lease of the
    /// port starts; after it, the port's next packet is reported again.
    async fn release(&mut self, port: LocalPort, reason: UnmapReason) {
        let Some(mut lease) = self.leases.remove(&port) else {
            return;
        };
        self.releasing.insert(port);
        let handle = lease.handle.take();
        let slot = Arc::clone(&lease.slot);
        drop(lease);
        let released_tx = self.released_tx.clone();
        tokio::spawn(async move {
            if let Some(mut handle) = handle {
                stop_loop(&mut handle).await;
                handle.release().await;
            }
            drop(slot);
            let _ = released_tx.send(port).await;
        });
        self.lifecycle(ConsentEvent::Unmapped { port, reason })
            .await;
    }

    async fn on_released(&mut self, port: LocalPort) {
        self.releasing.remove(&port);
        self.shared.forget_port(port);
        if self.requested_after_release.remove(&port) && self.shared.is_up() {
            self.consider(port, Trigger::Requested).await;
        }
    }

    /// A port the rate limits left aside: its next packet is reported again
    /// shortly, an explicit request is told.
    fn defer(&mut self, port: LocalPort, trigger: Trigger) {
        bump(&self.counters.rate_limited);
        if trigger == Trigger::Requested {
            self.emit_refusal(ConsentEvent::Refused {
                port,
                reason: RefusalReason::RateLimited,
            });
        } else {
            self.cool(port, DEFER_FOR);
        }
    }

    fn refuse(&mut self, port: LocalPort, trigger: Trigger, reason: RefusalReason) {
        let counter = match reason {
            RefusalReason::NotAuthorized => Some(&self.counters.not_authorized),
            RefusalReason::LeaseCap => Some(&self.counters.lease_cap),
            RefusalReason::NoEntitlement => Some(&self.counters.no_entitlement),
            RefusalReason::RateLimited => Some(&self.counters.rate_limited),
            RefusalReason::ExitRefused | RefusalReason::ExitUnanswered => {
                Some(&self.counters.exit_refused)
            }
            RefusalReason::NoTunnel => None,
        };
        if let Some(counter) = counter {
            bump(counter);
        }
        tracing::debug!(?reason, "consent mapping refused");
        if trigger == Trigger::Requested {
            self.emit_refusal(ConsentEvent::Refused { port, reason });
        } else {
            self.cool(port, self.config.refusal_cooldown);
        }
    }

    /// Leaves `port` alone for `period`. Its bit in the datapath's seen set
    /// stays up meanwhile, so its packets cost nothing more. At the bound,
    /// the entry closest to its end leaves the table but its port stays
    /// silent: an eviction never buys a free re-examination.
    fn cool(&mut self, port: LocalPort, period: Duration) {
        if self.cooldowns.len() >= MAX_COOLDOWNS
            && !self.cooldowns.contains_key(&port)
            && let Some(soonest) = self
                .cooldowns
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(p, _)| *p)
        {
            self.cooldowns.remove(&soonest);
        }
        self.cooldowns.insert(port, Instant::now() + period);
    }

    fn purge_cooldowns(&mut self) {
        let now = Instant::now();
        let shared = &self.shared;
        self.cooldowns.retain(|port, until| {
            let keep = *until > now;
            if !keep {
                shared.forget_port(*port);
            }
            keep
        });
    }

    /// A lifecycle event: waits for room rather than drop it.
    async fn lifecycle(&self, event: ConsentEvent) {
        let _ = self.events.send(event).await;
    }

    fn emit_refusal(&self, event: ConsentEvent) {
        if self.events.try_send(event).is_err() {
            bump(&self.counters.events_dropped);
        }
    }
}

fn spawn_loop<T: EntitlementSlot>(
    transport: &Arc<dyn GatewayTransport>,
    lease_tx: &mpsc::Sender<LeaseEvent>,
    lifetime_secs: u32,
    port: LocalPort,
    slot: Arc<T>,
    generation: u64,
) -> RefreshLoopHandle {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let handle = spawn_refresh_loop_via(
        MappingSpec::new(ForwardProtos::Udp, port.get(), lifetime_secs)
            .with_credential(Arc::new(move || slot.credential())),
        Arc::clone(transport),
        tx,
    );
    let lease_tx = lease_tx.clone();
    tokio::spawn(async move {
        while let Some(event) = rx.recv().await {
            let event = LeaseEvent {
                port,
                generation,
                event,
            };
            if lease_tx.send(event).await.is_err() {
                return;
            }
        }
    });
    handle
}

/// Stops a refresh loop and waits for it to end, so the next request for its
/// port does not find the port still in flight.
async fn stop_loop(handle: &mut RefreshLoopHandle) {
    let _ = tokio::time::timeout(LOOP_STOP_GRACE, handle.stop()).await;
}
