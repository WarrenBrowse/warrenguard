//! The lease half: which local sockets hold a consenting mapping, the refresh
//! loop that keeps each one alive through the in-tunnel transport, and what a
//! refusal costs.

use std::collections::HashMap;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::time::{Instant, MissedTickBehavior};
use warrenguard_natpmp_client::{
    ForwardProtos, GatewayTransport, MappingSpec, NatPmpEvent, NatPmpFailureReason,
    RefreshLoopHandle, SuggestionKind, spawn_refresh_loop_via,
};

use crate::LocalPort;
use crate::path::{ConsentPath, Observations, SessionState, Shared};

/// Leases one mapper holds at most, whatever its configuration asks.
pub const MAX_LEASES: usize = 16;
/// Ports remembered as refused at most; past it the one closest to the end
/// of its cooldown is forgotten first.
const MAX_COOLDOWNS: usize = 256;
/// Events queued for the deployer at most; past it an event is dropped and
/// counted.
const EVENT_CAPACITY: usize = 64;
/// Commands queued at most.
const COMMAND_CAPACITY: usize = 32;
/// Refresh-loop events queued for the mapper at most.
const LEASE_EVENT_CAPACITY: usize = 64;
/// How long a cancelled refresh loop is given to let go of its exchange
/// before the next request for its port is sent.
const LOOP_STOP_GRACE: Duration = Duration::from_secs(1);

/// What brought a port to the mapper.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Trigger {
    /// The datapath saw the first UDP packet of this source port.
    FirstPacket,
    /// The deployer asked for it ([`ConsentHandle::request`]).
    Requested,
}

/// The deployer's decision about a port: whether it may hold a consenting
/// mapping, and who owns its socket.
pub trait Authorizer: Send + Sync + 'static {
    /// Whatever identifies the socket's owner, kept for the life of the lease
    /// and handed back to [`Self::still_owned`].
    type Owner: Send + Sync + 'static;

    /// `Some(owner)` when the socket bound on `port` may have a mapping.
    fn authorize(
        &self,
        port: LocalPort,
        trigger: Trigger,
    ) -> impl Future<Output = Option<Self::Owner>> + Send;

    /// Whether `owner` still holds the socket on `port`. Asked for every
    /// lease at each [`ConsentConfig::recheck_every`]; `false` releases it.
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

/// The mapper's limits and cadences.
#[derive(Debug, Clone)]
pub struct ConsentConfig {
    /// Leases held at once, capped at [`MAX_LEASES`].
    pub max_leases: usize,
    /// Lifetime asked of the exit for each mapping.
    pub lifetime_secs: u32,
    /// How often every lease's owner is confirmed.
    pub recheck_every: Duration,
    /// How long a refused port is left alone before its next packet is
    /// examined again.
    pub refusal_cooldown: Duration,
}

impl Default for ConsentConfig {
    fn default() -> Self {
        Self {
            max_leases: 2,
            lifetime_secs: 3600,
            recheck_every: Duration::from_secs(30),
            refusal_cooldown: Duration::from_secs(60),
        }
    }
}

/// Why a port got no mapping.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusalReason {
    /// The [`Authorizer`] said no.
    NotAuthorized,
    /// [`ConsentConfig::max_leases`] leases are already held.
    LeaseCap,
    /// The [`SlotProvider`] had no slot left.
    NoEntitlement,
    /// No tunnel session is up.
    NoTunnel,
    /// The exit refused the request.
    ExitRefused,
    /// The exit did not answer.
    ExitUnanswered,
}

/// Why a mapping ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnmapReason {
    /// The socket's owner no longer holds it.
    OwnerGone,
    /// The deployer released it, lowered the cap, or stopped the mapper.
    Released,
    /// The tunnel went down.
    TunnelDown,
    /// The exit refused a renewal.
    ExitRefused,
}

/// What the deployer hears from the mapper.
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
    /// `port` got no mapping.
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
    /// Refusals by the authoriser.
    pub not_authorized: u64,
    /// Refusals at the lease cap.
    pub lease_cap: u64,
    /// Refusals for want of a slot.
    pub no_entitlement: u64,
    /// Refusals or failures at the exit.
    pub exit_refused: u64,
    /// Reports left alone because their port was cooling down.
    pub cooled_down: u64,
    /// Events dropped because the deployer's queue was full.
    pub events_dropped: u64,
}

#[derive(Default)]
struct Counters {
    leases_started: AtomicU64,
    not_authorized: AtomicU64,
    lease_cap: AtomicU64,
    no_entitlement: AtomicU64,
    exit_refused: AtomicU64,
    cooled_down: AtomicU64,
    events_dropped: AtomicU64,
}

impl Counters {
    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

/// The command queue is full; the deployer may retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandleBusy;

impl std::fmt::Display for HandleBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the consent mapper's command queue is full")
    }
}

impl std::error::Error for HandleBusy {}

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

    /// Releases the mapping of `port`, telling the exit.
    ///
    /// # Errors
    ///
    /// [`HandleBusy`] when the command queue is full.
    pub fn release(&self, port: LocalPort) -> Result<(), HandleBusy> {
        self.send(Command::Release(port))
    }

    /// Changes the lease cap (capped at [`MAX_LEASES`]); leases above a
    /// lowered cap are released.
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
    handle: RefreshLoopHandle,
    generation: u64,
    external_port: Option<u16>,
}

struct LeaseEvent {
    port: LocalPort,
    generation: u64,
    event: NatPmpEvent,
}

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
    leases: HashMap<LocalPort, Lease<A::Owner, S::Slot>>,
    cooldowns: HashMap<LocalPort, Instant>,
    next_generation: u64,
    counters: Arc<Counters>,
}

impl<A: Authorizer, S: SlotProvider> ConsentMapper<A, S> {
    /// A mapper on `path`, fed by its `observations`. Spawn
    /// [`Self::run`]; keep the handle and read the events.
    pub fn new(
        mut config: ConsentConfig,
        path: &ConsentPath,
        observations: Observations,
        authorizer: A,
        slots: S,
    ) -> (Self, ConsentHandle, mpsc::Receiver<ConsentEvent>) {
        config.max_leases = config.max_leases.min(MAX_LEASES);
        let (commands_tx, commands) = mpsc::channel(COMMAND_CAPACITY);
        let (events, events_rx) = mpsc::channel(EVENT_CAPACITY);
        let (lease_tx, lease_rx) = mpsc::channel(LEASE_EVENT_CAPACITY);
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
            leases: HashMap::new(),
            cooldowns: HashMap::new(),
            next_generation: 0,
            counters: Arc::clone(&counters),
        };
        let handle = ConsentHandle {
            commands: commands_tx,
            counters,
        };
        (mapper, handle, events_rx)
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
                changed = session.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let new = *session.borrow_and_update();
                    self.on_session(state, new).await;
                    state = new;
                }
                command = self.commands.recv() => match command {
                    None => break,
                    Some(command) => self.on_command(command, state.up).await,
                },
                Some(port) = self.observations.next() => {
                    if state.up {
                        self.consider(port, Trigger::FirstPacket).await;
                    }
                }
                Some(event) = self.lease_rx.recv() => self.on_lease_event(event),
                _ = recheck.tick() => self.recheck().await,
            }
        }
        let ports: Vec<LocalPort> = self.leases.keys().copied().collect();
        for port in ports {
            self.release(port, UnmapReason::Released);
        }
    }

    async fn on_session(&mut self, old: SessionState, new: SessionState) {
        if !new.up {
            for (port, lease) in self.leases.drain() {
                let mut handle = lease.handle;
                handle.cancel();
                emit(
                    &self.events,
                    &self.counters,
                    ConsentEvent::Unmapped {
                        port,
                        reason: UnmapReason::TunnelDown,
                    },
                );
            }
            return;
        }
        if old.up && new.epoch != old.epoch {
            self.remap_all().await;
        }
    }

    /// A new exit: every lease asks it afresh, with a server-picked port, so
    /// no public port follows the user from exit to exit.
    async fn remap_all(&mut self) {
        let ports: Vec<LocalPort> = self.leases.keys().copied().collect();
        for port in ports {
            let Some(lease) = self.leases.get_mut(&port) else {
                continue;
            };
            stop_loop(&mut lease.handle).await;
            let generation = self.next_generation;
            self.next_generation += 1;
            let slot = Arc::clone(&lease.slot);
            let handle = self.spawn_loop(port, slot, generation);
            if let Some(lease) = self.leases.get_mut(&port) {
                lease.handle = handle;
                lease.generation = generation;
                lease.external_port = None;
            }
        }
    }

    async fn on_command(&mut self, command: Command, up: bool) {
        match command {
            Command::Request(port) => {
                if up {
                    self.consider(port, Trigger::Requested).await;
                } else {
                    self.refuse(port, RefusalReason::NoTunnel);
                }
            }
            Command::Release(port) => self.release(port, UnmapReason::Released),
            Command::SetMaxLeases(max) => {
                self.config.max_leases = max.min(MAX_LEASES);
                while self.leases.len() > self.config.max_leases {
                    let Some(port) = self.leases.keys().next().copied() else {
                        break;
                    };
                    self.release(port, UnmapReason::Released);
                }
            }
        }
    }

    async fn consider(&mut self, port: LocalPort, trigger: Trigger) {
        if self.leases.contains_key(&port) {
            return;
        }
        if trigger == Trigger::FirstPacket
            && self
                .cooldowns
                .get(&port)
                .is_some_and(|until| *until > Instant::now())
        {
            Counters::bump(&self.counters.cooled_down);
            return;
        }
        if self.leases.len() >= self.config.max_leases {
            self.refuse(port, RefusalReason::LeaseCap);
            return;
        }
        let Some(owner) = self.authorizer.authorize(port, trigger).await else {
            self.refuse(port, RefusalReason::NotAuthorized);
            return;
        };
        if !self.shared.is_up() {
            return;
        }
        let Some(slot) = self.slots.acquire() else {
            self.refuse(port, RefusalReason::NoEntitlement);
            return;
        };
        let slot = Arc::new(slot);
        let generation = self.next_generation;
        self.next_generation += 1;
        let handle = self.spawn_loop(port, Arc::clone(&slot), generation);
        self.cooldowns.remove(&port);
        self.leases.insert(
            port,
            Lease {
                owner,
                slot,
                handle,
                generation,
                external_port: None,
            },
        );
        Counters::bump(&self.counters.leases_started);
    }

    fn spawn_loop(
        &self,
        port: LocalPort,
        slot: Arc<S::Slot>,
        generation: u64,
    ) -> RefreshLoopHandle {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let handle = spawn_refresh_loop_via(
            MappingSpec {
                protos: ForwardProtos::Udp,
                internal_port: port.get(),
                suggested_external_port: 0,
                lifetime_secs: self.config.lifetime_secs,
                suggestion: SuggestionKind::Sticky,
                credential: Some(Arc::new(move || slot.credential())),
            },
            Arc::clone(&self.transport),
            tx,
        );
        let lease_tx = self.lease_tx.clone();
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
                    emit(
                        &self.events,
                        &self.counters,
                        ConsentEvent::Mapped {
                            port,
                            external_port,
                        },
                    );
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
                Counters::bump(&self.counters.exit_refused);
                tracing::debug!(?reason, "consent mapping refused by the exit");
                self.cool(port);
                let event = match (lease.external_port, reason) {
                    (Some(_), _) => ConsentEvent::Unmapped {
                        port,
                        reason: UnmapReason::ExitRefused,
                    },
                    (None, NatPmpFailureReason::Other) => ConsentEvent::Refused {
                        port,
                        reason: RefusalReason::ExitUnanswered,
                    },
                    (None, _) => ConsentEvent::Refused {
                        port,
                        reason: RefusalReason::ExitRefused,
                    },
                };
                emit(&self.events, &self.counters, event);
            }
            NatPmpEvent::RateLimited { .. } | NatPmpEvent::Cancelled => {}
        }
    }

    async fn recheck(&mut self) {
        self.purge_cooldowns();
        let ports: Vec<LocalPort> = self.leases.keys().copied().collect();
        for port in ports {
            let owned = match self.leases.get(&port) {
                Some(lease) => self.authorizer.still_owned(port, &lease.owner).await,
                None => continue,
            };
            if !owned {
                self.release(port, UnmapReason::OwnerGone);
            }
        }
    }

    /// Ends `port`'s lease: the exit is told from the mapped port, then the
    /// slot is given back. The port may be reported again by its next packet.
    fn release(&mut self, port: LocalPort, reason: UnmapReason) {
        let Some(lease) = self.leases.remove(&port) else {
            return;
        };
        self.shared.forget_port(port);
        emit(
            &self.events,
            &self.counters,
            ConsentEvent::Unmapped { port, reason },
        );
        let Lease {
            mut handle, slot, ..
        } = lease;
        tokio::spawn(async move {
            stop_loop(&mut handle).await;
            handle.release().await;
            drop(slot);
        });
    }

    fn refuse(&mut self, port: LocalPort, reason: RefusalReason) {
        let counter = match reason {
            RefusalReason::NotAuthorized => Some(&self.counters.not_authorized),
            RefusalReason::LeaseCap => Some(&self.counters.lease_cap),
            RefusalReason::NoEntitlement => Some(&self.counters.no_entitlement),
            RefusalReason::ExitRefused | RefusalReason::ExitUnanswered => {
                Some(&self.counters.exit_refused)
            }
            RefusalReason::NoTunnel => None,
        };
        if let Some(counter) = counter {
            Counters::bump(counter);
        }
        tracing::debug!(?reason, "consent mapping refused");
        self.cool(port);
        emit(
            &self.events,
            &self.counters,
            ConsentEvent::Refused { port, reason },
        );
    }

    /// Leaves `port` alone for the cooldown. Its bit in the datapath's seen
    /// set stays up meanwhile, so its packets cost nothing more.
    fn cool(&mut self, port: LocalPort) {
        if self.cooldowns.len() >= MAX_COOLDOWNS
            && !self.cooldowns.contains_key(&port)
            && let Some(soonest) = self
                .cooldowns
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(p, _)| *p)
        {
            self.cooldowns.remove(&soonest);
            self.shared.forget_port(soonest);
        }
        self.cooldowns
            .insert(port, Instant::now() + self.config.refusal_cooldown);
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
}

/// Cancels a refresh loop and gives it a moment to drop its exchange, so the
/// next request for its port does not find the port still in flight.
async fn stop_loop(handle: &mut RefreshLoopHandle) {
    handle.cancel();
    let deadline = Instant::now() + LOOP_STOP_GRACE;
    while !handle.is_finished() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn emit(events: &mpsc::Sender<ConsentEvent>, counters: &Counters, event: ConsentEvent) {
    if events.try_send(event).is_err() {
        Counters::bump(&counters.events_dropped);
    }
}
