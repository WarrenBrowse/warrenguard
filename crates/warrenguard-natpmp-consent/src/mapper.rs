//! The lease half: which local sockets hold a consenting mapping, the refresh
//! loop that keeps each one alive through the in-tunnel transport, and what a
//! refusal costs.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::Poll;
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
/// First-packet examinations allowed in a burst; the bucket refills at
/// [`AUTHORIZE_PER_SECOND`].
pub const AUTHORIZE_BURST: u32 = 8;
/// First-packet examinations allowed per second once the burst is spent.
pub const AUTHORIZE_PER_SECOND: u32 = 2;
/// Examinations of explicit requests allowed in a burst, from a budget of
/// their own that datapath traffic never spends.
pub const REQUEST_BURST: u32 = 8;
/// Examinations of explicit requests allowed per second past the burst.
pub const REQUEST_PER_SECOND: u32 = 2;
/// Leases started in any 60 s window at most (remaps on a new exit aside).
pub const LEASE_STARTS_PER_MINUTE: usize = 4;
/// First-packet reports that wait for the examination budget at most.
///
/// Bound: once a burst of new ports has passed, a port that keeps sending is
/// examined within `WAITING_CAPACITY / AUTHORIZE_PER_SECOND` (16 s) plus
/// [`DRAIN_EVERY`] plus its own sending interval, and at most one more
/// minute if [`LEASE_STARTS_PER_MINUTE`] is spent. While an unprivileged
/// process keeps opening new sockets faster than that, first packets alone
/// carry no bound; [`ConsentHandle::request`] does, with its own budget.
pub const WAITING_CAPACITY: usize = 32;
/// How often postponed reports are examined and expired cooldowns end.
pub const DRAIN_EVERY: Duration = Duration::from_millis(250);
/// Ended leases kept in the [`LeaseTable`].
pub const ENDED_KEPT: usize = 64;
/// Refusals queued for the deployer at most; past it one is dropped and
/// counted.
const REFUSAL_CAPACITY: usize = 64;
/// Commands queued at most.
const COMMAND_CAPACITY: usize = 32;
/// Refresh-loop events queued for the mapper at most.
const LEASE_EVENT_CAPACITY: usize = 64;
/// How long a stopped refresh loop is given to end (it is bounded by the
/// client's own release budget).
const LOOP_STOP_GRACE: Duration = Duration::from_secs(2);

/// How long [`ConsentMapper::run`] waits, once its handles are gone, for the
/// deletes it sent: a loop's stop, then one release.
pub const RELEASE_WAIT_BOUND: Duration = Duration::from_millis(
    LOOP_STOP_GRACE.as_millis() as u64
        + warrenguard_natpmp_client::RELEASE_BUDGET.as_millis() as u64,
);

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

    /// A free slot, or `None` when the budget is spent. Called from the
    /// mapper's loop: it answers at once, never blocking or waiting on I/O.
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
    /// The exit refused the request or a renewal.
    ExitRefused,
    /// The exit never answered.
    ExitUnanswered,
}

/// What one live lease looks like to the deployer.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum LeaseState {
    /// Asked of the exit, not granted yet (also after an exit change).
    Requesting,
    /// Granted by the current exit.
    Mapped {
        /// The public port the exit granted.
        external_port: u16,
    },
}

// A public port is a correlation handle: never rendered.
impl std::fmt::Debug for LeaseState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Requesting => f.write_str("Requesting"),
            Self::Mapped { .. } => f.write_str("Mapped(..)"),
        }
    }
}

/// A lease that ended.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct EndedLease {
    /// The local socket's port.
    pub port: LocalPort,
    /// Why it ended.
    pub reason: UnmapReason,
    /// The [`LeaseTable::version`] that recorded the end.
    pub version: u64,
}

// Ports are correlation handles: never rendered.
impl std::fmt::Debug for EndedLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "EndedLease({:?})", self.reason)
    }
}

/// The mapper's state as the deployer reads it, through a `watch`: the live
/// leases, and the last [`ENDED_KEPT`] that ended.
///
/// Read it by cloning (`receiver.borrow().clone()`) and let go of the
/// borrow at once: a borrow held across an await blocks the mapper's next
/// publish, and the mapper with it.
///
/// The mapper replaces it and never waits for the deployer: a deployer that
/// reads late sees the latest table, with `version` telling how many changes
/// it skipped, and an ended lease it never saw may have left `ended`. A
/// receiver nobody reads delays what the deployer sees, never what the
/// mapper enforces.
#[derive(Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LeaseTable {
    /// Moves on every change.
    pub version: u64,
    /// Every live lease, by local port.
    pub leases: BTreeMap<LocalPort, LeaseState>,
    /// The leases that ended most recently, oldest first.
    pub ended: VecDeque<EndedLease>,
    /// Ports whose lease ended and whose delete is still on its way: their
    /// slot comes back when they leave this set.
    pub releasing: BTreeSet<LocalPort>,
}

impl std::fmt::Debug for LeaseTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseTable")
            .field("version", &self.version)
            .field("leases", &self.leases.len())
            .field("ended", &self.ended.len())
            .field("releasing", &self.releasing.len())
            .finish()
    }
}

/// A port the deployer asked for through [`ConsentHandle::request`] that got
/// no mapping. Dropped, and counted, when the deployer reads too late.
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Refusal {
    /// The local socket's port.
    pub port: LocalPort,
    /// Why.
    pub reason: RefusalReason,
}

impl std::fmt::Debug for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Refusal({:?})", self.reason)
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
    /// Examinations postponed by the examination or lease-start limits.
    pub rate_limited: u64,
    /// Postponed reports that found the waiting list full: their port reports
    /// again on its next packet.
    pub waiting_full: u64,
    /// Refusals or failures at the exit.
    pub exit_refused: u64,
    /// Reports left alone because their port was cooling down.
    pub cooled_down: u64,
    /// Refusals dropped because the deployer's queue was full.
    pub refusals_dropped: u64,
    /// Changes published to the [`LeaseTable`]; a reader that sees `version`
    /// jump by more than one read late, and missed nothing it needs.
    pub table_updates: u64,
}

#[derive(Default)]
struct Counters {
    leases_started: AtomicU64,
    not_authorized: AtomicU64,
    lease_cap: AtomicU64,
    no_entitlement: AtomicU64,
    rate_limited: AtomicU64,
    waiting_full: AtomicU64,
    exit_refused: AtomicU64,
    cooled_down: AtomicU64,
    refusals_dropped: AtomicU64,
    table_updates: AtomicU64,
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
    /// Asks for a consenting mapping of `port`, through the authoriser with
    /// [`Trigger::Requested`], past any cooldown, and with an examination
    /// budget of its own, so the datapath's traffic never delays it.
    ///
    /// The authoriser's answer is the only check. An authoriser that approves
    /// a requested port without resolving its holder (a user's fixed-port
    /// rule) makes the port consenting for whatever binds it: a source-stable
    /// public port, linkable across every destination it talks to.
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
            waiting_full: get(&c.waiting_full),
            exit_refused: get(&c.exit_refused),
            cooled_down: get(&c.cooled_down),
            refusals_dropped: get(&c.refusals_dropped),
            table_updates: get(&c.table_updates),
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
    /// The deployer was shown it mapped, on this exit or an earlier one.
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

/// A token bucket.
struct Bucket {
    tokens: f64,
    burst: f64,
    per_second: f64,
    at: Instant,
}

impl Bucket {
    fn new(burst: u32, per_second: u32) -> Self {
        Self {
            tokens: f64::from(burst),
            burst: f64::from(burst),
            per_second: f64::from(per_second),
            at: Instant::now(),
        }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        let refill = now.duration_since(self.at).as_secs_f64() * self.per_second;
        self.tokens = (self.tokens + refill).min(self.burst);
        self.at = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Refused ports and when each may be examined again, with no eviction: one
/// deadline per possible port (whole seconds since the mapper started), and
/// the order they expire in.
struct Cooldowns {
    start: Instant,
    until: Box<[u32]>,
    order: VecDeque<(u16, u32)>,
}

impl Cooldowns {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            until: vec![0; usize::from(u16::MAX) + 1].into_boxed_slice(),
            order: VecDeque::new(),
        }
    }

    /// Whole seconds since the start, from 1, so that 0 means "not cooling".
    fn now(&self) -> u32 {
        u32::try_from(self.start.elapsed().as_secs())
            .unwrap_or(u32::MAX - 1)
            .saturating_add(1)
    }

    fn cooling(&self, port: LocalPort) -> bool {
        self.until[usize::from(port.get())] > self.now()
    }

    fn cool(&mut self, port: LocalPort, period: Duration) {
        let secs = u32::try_from(period.as_millis().div_ceil(1000)).unwrap_or(u32::MAX);
        let until = self.now().saturating_add(secs.max(1));
        let slot = &mut self.until[usize::from(port.get())];
        let tracked = *slot != 0;
        *slot = until;
        if !tracked {
            self.order.push_back((port.get(), until));
        }
    }

    /// Ends every expired cooldown, calling `forget` for its port.
    fn expire(&mut self, mut forget: impl FnMut(u16)) {
        let now = self.now();
        while let Some(&(port, until)) = self.order.front() {
            if until > now {
                break;
            }
            self.order.pop_front();
            let current = self.until[usize::from(port)];
            if current <= now {
                self.until[usize::from(port)] = 0;
                forget(port);
            } else {
                // Cooled again since: wait for the later deadline.
                self.order.push_back((port, current));
            }
        }
    }
}

/// Polls every future to completion, concurrently, in one task.
async fn join_all<F: Future>(futures: Vec<F>) -> Vec<F::Output> {
    let mut futures: Vec<Pin<Box<F>>> = futures.into_iter().map(Box::pin).collect();
    let mut outputs: Vec<Option<F::Output>> = futures.iter().map(|_| None).collect();
    poll_fn(|cx| {
        let mut pending = false;
        for (future, output) in futures.iter_mut().zip(outputs.iter_mut()) {
            if output.is_none() {
                match future.as_mut().poll(cx) {
                    Poll::Ready(value) => *output = Some(value),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;
    outputs.into_iter().flatten().collect()
}

/// What [`ConsentMapper::new`] hands back.
#[non_exhaustive]
pub struct MapperParts<A: Authorizer, S: SlotProvider> {
    /// The mapper: spawn [`ConsentMapper::run`].
    pub mapper: ConsentMapper<A, S>,
    /// Drives the mapper; dropping every clone stops it.
    pub handle: ConsentHandle,
    /// The live lease table. Clone it out of the borrow and never hold the
    /// borrow: a held borrow blocks the mapper's next publish.
    pub leases: watch::Receiver<LeaseTable>,
    /// Refusals of ports the deployer asked for.
    pub refusals: mpsc::Receiver<Refusal>,
}

/// Holds the consenting mappings of local sockets: one refresh loop per
/// lease over the in-tunnel transport, so the map, every renewal and the
/// delete leave from the mapped port itself.
///
/// Its loop never waits on the deployer: the lease table is replaced, never
/// queued, and a refusal the deployer is too slow to read is dropped.
pub struct ConsentMapper<A: Authorizer, S: SlotProvider> {
    config: ConsentConfig,
    shared: Arc<Shared>,
    transport: Arc<dyn GatewayTransport>,
    observations: Observations,
    authorizer: A,
    slots: S,
    commands: mpsc::Receiver<Command>,
    table: watch::Sender<LeaseTable>,
    refusals: mpsc::Sender<Refusal>,
    lease_tx: mpsc::Sender<LeaseEvent>,
    lease_rx: mpsc::Receiver<LeaseEvent>,
    released_tx: mpsc::Sender<LocalPort>,
    released_rx: mpsc::Receiver<LocalPort>,
    /// Set once the mapper stops: a delete is no longer sent again, the
    /// teardown keeping a single attempt within its own bound.
    stopping: watch::Sender<bool>,
    leases: HashMap<LocalPort, Lease<A::Owner, S::Slot>>,
    /// Ports whose delete is on its way; no new lease until it has gone.
    releasing: HashSet<LocalPort>,
    /// Ports asked for while their delete was on its way.
    requested_after_release: HashSet<LocalPort>,
    cooldowns: Cooldowns,
    /// First-packet reports postponed by the limits, examined in order.
    waiting: VecDeque<LocalPort>,
    waiting_set: HashSet<LocalPort>,
    observed_bucket: Bucket,
    requested_bucket: Bucket,
    recent_starts: VecDeque<Instant>,
    next_generation: u64,
    next_start: u64,
    counters: Arc<Counters>,
}

impl<A: Authorizer, S: SlotProvider> ConsentMapper<A, S> {
    /// A mapper on `path`, fed by its `observations`. Spawn [`Self::run`],
    /// keep the handle, and read the lease table and the refusals.
    ///
    /// Neither receiver needs to be read for the mapper to work: an
    /// undrained receiver delays what the deployer sees, never ownership
    /// checks, releases, session handling or commands.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for a configuration it cannot run with.
    #[expect(
        clippy::new_ret_no_self,
        reason = "the mapper comes with the handle and the receivers that drive and observe it"
    )]
    pub fn new(
        config: ConsentConfig,
        path: &ConsentPath,
        observations: Observations,
        authorizer: A,
        slots: S,
    ) -> Result<MapperParts<A, S>, ConfigError> {
        let config = config.validated()?;
        let (commands_tx, commands) = mpsc::channel(COMMAND_CAPACITY);
        let (table, leases) = watch::channel(LeaseTable::default());
        let (refusals_tx, refusals) = mpsc::channel(REFUSAL_CAPACITY);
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
            table,
            refusals: refusals_tx,
            lease_tx,
            lease_rx,
            released_tx,
            released_rx,
            stopping: watch::Sender::new(false),
            leases: HashMap::new(),
            releasing: HashSet::new(),
            requested_after_release: HashSet::new(),
            cooldowns: Cooldowns::new(),
            waiting: VecDeque::new(),
            waiting_set: HashSet::new(),
            observed_bucket: Bucket::new(AUTHORIZE_BURST, AUTHORIZE_PER_SECOND),
            requested_bucket: Bucket::new(REQUEST_BURST, REQUEST_PER_SECOND),
            recent_starts: VecDeque::new(),
            next_generation: 0,
            next_start: 0,
            counters: Arc::clone(&counters),
        };
        let handle = ConsentHandle {
            commands: commands_tx,
            counters,
        };
        Ok(MapperParts {
            mapper,
            handle,
            leases,
            refusals,
        })
    }

    /// Runs until every [`ConsentHandle`] is dropped, then releases every
    /// lease. Never waits on the deployer.
    pub async fn run(mut self) {
        let mut session: watch::Receiver<SessionState> = self.shared.session();
        let mut state = *session.borrow_and_update();
        let mut recheck = tokio::time::interval_at(
            Instant::now() + self.config.recheck_every,
            self.config.recheck_every,
        );
        recheck.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut drain = tokio::time::interval_at(Instant::now() + DRAIN_EVERY, DRAIN_EVERY);
        drain.set_missed_tick_behavior(MissedTickBehavior::Delay);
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
                Some(event) = self.lease_rx.recv() => self.on_lease_event(event),
                command = self.commands.recv() => match command {
                    None => break,
                    Some(command) => self.on_command(command).await,
                },
                // Ownership checks and the waiting list come before new
                // reports, so a flood of reports never starves them.
                _ = recheck.tick() => self.recheck().await,
                _ = drain.tick() => self.drain().await,
                Some(port) = self.observations.next() => {
                    if self.shared.is_up() {
                        self.consider(port, Trigger::FirstPacket).await;
                    } else {
                        self.shared.forget_port(port);
                    }
                }
            }
        }
        self.stopping.send_replace(true);
        let mut ports: Vec<(u64, LocalPort)> =
            self.leases.iter().map(|(p, l)| (l.started, *p)).collect();
        ports.sort_unstable_by(|a, b| b.cmp(a));
        for (_, port) in ports {
            self.release(port, UnmapReason::Released);
        }
        // Returns once the deletes are through, so a caller that awaits the
        // mapper before tearing the session down does not cut them off; and
        // within the time a release may take, since a release task that dies
        // never says it is done.
        let deadline = Instant::now() + RELEASE_WAIT_BOUND;
        while !self.releasing.is_empty() {
            let Ok(Some(port)) = tokio::time::timeout_at(deadline, self.released_rx.recv()).await
            else {
                break;
            };
            self.releasing.remove(&port);
            self.publish(|table| {
                table.releasing.remove(&port);
            });
        }
    }

    async fn on_session(&mut self, old: SessionState, new: SessionState) {
        if !new.up {
            let ports: Vec<LocalPort> = self.leases.keys().copied().collect();
            for port in ports {
                // Dropping the lease stops its loop; the exit forgets the
                // mapping with the session.
                self.leases.remove(&port);
                self.publish_end(port, UnmapReason::TunnelDown);
            }
            for port in self.waiting.drain(..) {
                self.waiting_set.remove(&port);
            }
            return;
        }
        if old.up && new.epoch != old.epoch {
            self.remap_all().await;
        }
    }

    /// A new exit: every lease whose owner still holds its socket asks it
    /// afresh, with a server-picked port, so no public port follows the user
    /// from exit to exit. Owners are confirmed, and loops stopped, all at
    /// once. A lease whose owner left is released with a delete on the new
    /// exit, in case a request of the old loop reached it across the switch.
    async fn remap_all(&mut self) {
        let ports: Vec<LocalPort> = self.leases.keys().copied().collect();
        let checks: Vec<_> = ports
            .iter()
            .filter_map(|port| {
                self.leases
                    .get(port)
                    .map(|lease| self.owner_holds(*port, &lease.owner))
            })
            .collect();
        let owned = join_all(checks).await;
        let mut kept = Vec::new();
        for (port, owned) in ports.into_iter().zip(owned) {
            if owned {
                kept.push(port);
            } else {
                self.release(port, UnmapReason::OwnerGone);
            }
        }
        let mut handles: Vec<RefreshLoopHandle> = kept
            .iter()
            .filter_map(|port| {
                self.leases
                    .get_mut(port)
                    .and_then(|lease| lease.handle.take())
            })
            .collect();
        join_all(handles.iter_mut().map(stop_loop).collect()).await;
        drop(handles);
        for port in kept {
            let Some(lease) = self.leases.get(&port) else {
                continue;
            };
            let generation = self.next_generation;
            self.next_generation += 1;
            let handle = spawn_loop(
                &self.transport,
                &self.lease_tx,
                self.config.lifetime_secs,
                port,
                Arc::clone(&lease.slot),
                generation,
            );
            if let Some(lease) = self.leases.get_mut(&port) {
                lease.handle = Some(handle);
                lease.generation = generation;
                lease.external_port = None;
            }
            self.publish(|table| {
                table.leases.insert(port, LeaseState::Requesting);
            });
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
                self.release(port, UnmapReason::Released);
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
                    self.release(port, UnmapReason::Released);
                }
            }
        }
    }

    /// Whether a lease may start now as far as the per-minute limit goes.
    fn may_start(&mut self) -> bool {
        let now = Instant::now();
        while self
            .recent_starts
            .front()
            .is_some_and(|at| now.duration_since(*at) >= Duration::from_secs(60))
        {
            self.recent_starts.pop_front();
        }
        self.recent_starts.len() < LEASE_STARTS_PER_MINUTE
    }

    async fn consider(&mut self, port: LocalPort, trigger: Trigger) {
        if self.leases.contains_key(&port) {
            return;
        }
        if self.waiting_set.contains(&port) {
            if trigger == Trigger::FirstPacket {
                return;
            }
            // The guaranteed path: a request is never left behind the list.
            self.waiting.retain(|waiting| *waiting != port);
            self.waiting_set.remove(&port);
        }
        if self.releasing.contains(&port) {
            if trigger == Trigger::Requested {
                self.requested_after_release.insert(port);
            }
            return;
        }
        if trigger == Trigger::FirstPacket && self.cooldowns.cooling(port) {
            bump(&self.counters.cooled_down);
            return;
        }
        if self.leases.len() >= self.config.max_leases {
            self.refuse(port, trigger, RefusalReason::LeaseCap);
            return;
        }
        // First packets are examined strictly in arrival order: while any
        // waits, a newcomer joins the end of the list, token or not. The
        // bucket refills between drain ticks, so without the first clause a
        // newcomer arriving in that gap takes the token a waiting port is
        // owed.
        let admitted = self.may_start()
            && match trigger {
                Trigger::FirstPacket => self.waiting.is_empty() && self.observed_bucket.take(),
                Trigger::Requested => self.requested_bucket.take(),
            };
        if !admitted {
            self.postpone(port, trigger);
            return;
        }
        self.examine(port, trigger).await;
    }

    /// Examines the postponed first-packet reports, in order, as far as the
    /// limits allow.
    async fn drain(&mut self) {
        self.expire_cooldowns();
        while let Some(&port) = self.waiting.front() {
            if !self.shared.is_up() {
                break;
            }
            if self.leases.len() >= self.config.max_leases {
                self.waiting.pop_front();
                self.waiting_set.remove(&port);
                self.refuse(port, Trigger::FirstPacket, RefusalReason::LeaseCap);
                continue;
            }
            if !self.may_start() || !self.observed_bucket.take() {
                break;
            }
            self.waiting.pop_front();
            self.waiting_set.remove(&port);
            self.examine(port, Trigger::FirstPacket).await;
        }
    }

    async fn examine(&mut self, port: LocalPort, trigger: Trigger) {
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
        self.recent_starts.push_back(Instant::now());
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
        self.publish(|table| {
            table.leases.insert(port, LeaseState::Requesting);
        });
    }

    fn on_lease_event(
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
                    self.publish(|table| {
                        table
                            .leases
                            .insert(port, LeaseState::Mapped { external_port });
                    });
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
                self.cooldowns.cool(port, self.config.refusal_cooldown);
                // Shown in the table as requesting, so its end is recorded
                // there too, whether or not it was ever granted.
                let ended = if reason == NatPmpFailureReason::Other {
                    UnmapReason::ExitUnanswered
                } else {
                    UnmapReason::ExitRefused
                };
                self.publish_end(port, ended);
                if !was_mapped && trigger == Trigger::Requested {
                    let reason = if reason == NatPmpFailureReason::Other {
                        RefusalReason::ExitUnanswered
                    } else {
                        RefusalReason::ExitRefused
                    };
                    self.emit_refusal(port, reason);
                }
            }
            NatPmpEvent::RateLimited { .. } | NatPmpEvent::Cancelled => {}
        }
    }

    /// Confirms every lease's owner, all at once.
    async fn recheck(&mut self) {
        self.expire_cooldowns();
        let ports: Vec<LocalPort> = self.leases.keys().copied().collect();
        let checks: Vec<_> = ports
            .iter()
            .filter_map(|port| {
                self.leases
                    .get(port)
                    .map(|lease| self.owner_holds(*port, &lease.owner))
            })
            .collect();
        let owned = join_all(checks).await;
        for (port, owned) in ports.into_iter().zip(owned) {
            if !owned {
                self.release(port, UnmapReason::OwnerGone);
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
    fn release(&mut self, port: LocalPort, reason: UnmapReason) {
        let Some(mut lease) = self.leases.remove(&port) else {
            return;
        };
        self.releasing.insert(port);
        self.publish(|table| {
            table.releasing.insert(port);
        });
        let handle = lease.handle.take();
        let slot = Arc::clone(&lease.slot);
        drop(lease);
        let released_tx = self.released_tx.clone();
        let mut stopping = self.stopping.subscribe();
        tokio::spawn(async move {
            if let Some(mut handle) = handle {
                stop_loop(&mut handle).await;
                let answered = handle.release().await;
                // A delete lost on the way is sent again, the port listed as
                // releasing and its slot held until the retries are through:
                // the slot's entitlement backs no other mapping while this one
                // may still stand at the exit. A teardown cuts the retries: it
                // keeps its single attempt.
                if !answered && !*stopping.borrow_and_update() {
                    tokio::select! {
                        _ = handle.confirm_release() => {}
                        _ = stopping.wait_for(|stopping| *stopping) => {}
                    }
                }
                drop(slot);
            } else {
                drop(slot);
            }
            let _ = released_tx.send(port).await;
        });
        self.publish_end(port, reason);
    }

    async fn on_released(&mut self, port: LocalPort) {
        self.releasing.remove(&port);
        self.publish(|table| {
            table.releasing.remove(&port);
        });
        self.shared.forget_port(port);
        if self.requested_after_release.remove(&port) && self.shared.is_up() {
            self.consider(port, Trigger::Requested).await;
        }
    }

    /// A report the limits postponed. A first packet waits its turn in a
    /// short list, examined in order; when the list is full its port is
    /// forgotten at once and reports again on its next packet, so nothing is
    /// ever silenced for having been postponed. An explicit request is told.
    fn postpone(&mut self, port: LocalPort, trigger: Trigger) {
        bump(&self.counters.rate_limited);
        if trigger == Trigger::Requested {
            self.emit_refusal(port, RefusalReason::RateLimited);
        } else if self.waiting.len() < WAITING_CAPACITY {
            self.waiting.push_back(port);
            self.waiting_set.insert(port);
        } else {
            bump(&self.counters.waiting_full);
            self.shared.forget_port(port);
        }
    }

    /// A refusal: a first packet's port stays silent for the cooldown, an
    /// explicit request is told.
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
            self.emit_refusal(port, reason);
        } else {
            self.cooldowns.cool(port, self.config.refusal_cooldown);
        }
    }

    fn expire_cooldowns(&mut self) {
        let shared = &self.shared;
        self.cooldowns.expire(|port| {
            if let Some(port) = LocalPort::new(port) {
                shared.forget_port(port);
            }
        });
    }

    /// Publishes a change of the lease table. A `watch` holds the latest
    /// table and never fills, so a mapping is announced whatever the bounded
    /// refusal queue holds: nothing can stand in front of this send.
    fn publish(&self, change: impl FnOnce(&mut LeaseTable)) {
        self.table.send_modify(|table| {
            change(table);
            table.version += 1;
        });
        bump(&self.counters.table_updates);
    }

    fn publish_end(&self, port: LocalPort, reason: UnmapReason) {
        self.publish(|table| {
            table.leases.remove(&port);
            if table.ended.len() >= ENDED_KEPT {
                table.ended.pop_front();
            }
            let version = table.version + 1;
            table.ended.push_back(EndedLease {
                port,
                reason,
                version,
            });
        });
    }

    fn emit_refusal(&self, port: LocalPort, reason: RefusalReason) {
        if self.refusals.try_send(Refusal { port, reason }).is_err() {
            bump(&self.counters.refusals_dropped);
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
