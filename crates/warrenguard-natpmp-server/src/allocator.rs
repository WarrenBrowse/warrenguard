//! In-RAM port-forwarding allocation pool with abuse mitigations
//! (cooldown, anti-predictable-rotation, rate-limit).
//!
//! **No disk persistence**: reboot = full reset, by design no-log.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use rand::RngExt;
use warrenguard_config::{
    NATPMP_EXTERNAL_PORT_MAX, NATPMP_EXTERNAL_PORT_MIN, NATPMP_LIFETIME_MAX_SECS,
    NATPMP_LIFETIME_MIN_SECS, NATPMP_PORT_COOLDOWN_SECS, NATPMP_QUOTA_PER_CLIENT_IP,
    NATPMP_RATE_LIMIT_MAX_PER_WINDOW, NATPMP_RATE_LIMIT_WINDOW_SECS,
};

use crate::protocol::RateLimitInfo;
use crate::{Allocation, NatPmpError, Proto};

/// Resolves which tunnel addresses answer for the same tenant, so the
/// per-client quota bounds a SUBSCRIBER rather than a session.
///
/// The allocator knows a client only by the inner address its NAT-PMP
/// datagrams come from, and a deployer that places each live session of one
/// identity on its own address (as Warren does, to keep two sessions from
/// stealing each other's downlink) hands it several addresses for one payer.
/// The budget would then be per session, and opening sessions would multiply
/// it. The deployer holds the mapping, so it supplies it here.
///
/// Deliberately shaped as addresses in, addresses out: no identity material
/// enters the engine, and the allocator cannot log or leak one.
///
/// The callback runs with the allocator's lock released, at most once per
/// request, so an implementation may read the [`Allocator`] back and may take
/// its own locks. It still runs synchronously on the request path: a slow
/// answer delays that request, and every request queued behind it when the
/// caller serializes its requests, as the nftables backend does.
pub trait QuotaPeers: Send + Sync {
    /// Every address that shares `client_ip`'s port budget, `client_ip`
    /// included. An unknown address answers with just itself.
    fn peer_addresses(&self, client_ip: Ipv4Addr) -> Vec<Ipv4Addr>;
}

/// Tells the allocator whether a tunnel address still holds a live session.
///
/// The allocator refuses a suggested port held by another address, which is
/// what stops one client from taking a port another is actively serving. That
/// same refusal hits a client whose own session died and came back on a new
/// address, and its pinned port then stays dead for the whole cooldown. A
/// deployer that already tracks live sessions (it must, to reap orphaned
/// leases) can answer here, and the allocator then lets a tenant take a port
/// back from its OWN departed address, never from a live holder.
///
/// Shaped like [`QuotaPeers`]: addresses in, a verdict out, no identity
/// material. Unwired, the allocator cannot tell a departed holder from a live
/// one and refuses both.
///
/// Like [`QuotaPeers`], the callback runs with the allocator's lock released,
/// at most once per request.
pub trait LiveSessions: Send + Sync {
    /// True when `client_ip` currently holds a live tunnel session.
    ///
    /// **Answer true whenever you are not certain the session is gone.** The
    /// whole anti-theft property rests on this verdict: a false negative hands
    /// one device's port to another device of the same account, and a device
    /// that is merely between two datagrams looks gone to anything that is not
    /// the exit's own liveness view. Feed it from the same view the deployer's
    /// orphan reaper diffs against (in warrenguard, the live downlink routes
    /// `warrenguard_multihop_server::ActiveTunnelIpv4s` exposes), so a port is
    /// only ever reclaimed once that reaper would also have reclaimed it.
    fn has_live_session(&self, client_ip: Ipv4Addr) -> bool;
}

/// Tells the allocator how many ports one client may hold, when that is not
/// one number for everybody.
///
/// A deployer that gates port forwarding on something the client presents (a
/// subscription tier, a credential) knows the answer per client; the
/// allocator does not. `None` means "no answer", and the allocator then
/// applies its configured default, which is what lets a deployer degrade
/// gracefully when it cannot verify what the client presented instead of
/// refusing the request.
///
/// Like [`QuotaPeers`], the callback runs with the allocator's lock released,
/// at most once per request.
pub trait PortBudget: Send + Sync {
    /// Ports what `client_ip` presented buys, or `None` for the default.
    ///
    /// The quota counts the ports of the requester's whole tenant
    /// ([`QuotaPeers`]), so the allocator measures them against the sum of
    /// the answers of every address of that tenant; an address answering
    /// `None` adds nothing to a peer's sum, and a requester answering `None`
    /// gets the configured quota. Answer for `client_ip` alone: a credential
    /// counted under two addresses would be counted twice.
    fn budget_for(&self, client_ip: Ipv4Addr) -> Option<usize>;
}

/// Hears about every mapping that leaves the table on the engine's own
/// decision, so a deployer that keeps something per mapping can drop it with
/// the mapping.
///
/// Reported: a client's release, a release through the backend (including the
/// rollback of an allocation whose rule could not be installed), a lease the
/// expiry sweep drops, and the old port of a refresh that moved or of a port
/// reclaimed from a departed address. A renewal that keeps its port is not a
/// removal and is not reported: the mapping never stops existing.
///
/// NOT reported: what the deployer removes itself
/// ([`Allocator::take_active_for_ip`], [`Allocator::take_active_for_port`],
/// [`Allocator::take_active_for_slot`], [`Allocator::revoke_for_abuse`]).
/// Those calls return what they removed, and the caller may need to read what
/// it bound to a mapping before dropping it, which a report sent from inside
/// the call would already have destroyed.
///
/// Like [`QuotaPeers`], the callback runs with the allocator's lock released,
/// on the thread that made the call.
pub trait ReleaseObserver: Send + Sync {
    /// `allocations` have left the table. Never called with an empty slice.
    fn released(&self, allocations: &[Allocation]);
}

/// A mapping [`Allocator::revoke_for_abuse`] took off its tenant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedAllocation {
    /// The mapping removed, for backend teardown and for whatever the
    /// deployer bound to it.
    pub allocation: Allocation,
    /// Since when the tenant it was taken from has held this port with no
    /// other client holding it in between, so a report naming an earlier
    /// incident is not blamed on a tenant that took the port afterwards.
    ///
    /// Renewals and the second leg of a pair keep it, and so does a takeover
    /// of the port from a departed address of the same tenant (the port never
    /// left that tenant). So does the tenant taking the port back while its
    /// release cooldown runs, after a release or a lapsed lease: nobody else
    /// can hold the port in between, and a tenant must not restart its
    /// holding by deleting and re-mapping. Anything else starts a new
    /// holding: the port coming back after the cooldown, a move to another
    /// port. A mapping restored after a restart is held since its restore, the
    /// earliest instant this process can vouch for. RAM only; it is never
    /// logged.
    pub held_since: Instant,
}

/// Tunable configuration for the [`Allocator`]. Use [`Allocator::new`]
/// for the Warren defaults; reach for `with_config` when a test needs
/// to shrink limits or a future subscription tier needs to widen the
/// per-client quota.
#[derive(Debug, Clone, Copy)]
pub struct AllocatorConfig {
    /// Inclusive `(low, high)` port range.
    pub range: (u16, u16),
    /// Cooldown applied to a freed port before it can be reused.
    pub cooldown: Duration,
    /// Max allocations per sliding `rate_limit_window` for one
    /// source IP.
    pub rate_limit_max: usize,
    /// Sliding window for the per-source rate limit.
    pub rate_limit_window: Duration,
    /// Max simultaneous distinct external PORT NUMBERS per client. A
    /// TCP + UDP pair on one port counts once.
    ///
    /// "Client" means one source address, unless the deployer wires a
    /// [`QuotaPeers`] grouping, in which case it means one tenant across
    /// every address it holds. Without that grouping, a deployer whose
    /// clients can hold several addresses at once (one per live session)
    /// grants this budget per session, so opening sessions multiplies it.
    pub quota_per_client: usize,
}

impl AllocatorConfig {
    /// Build the Warren defaults (range 49152-65535, 5 min cooldown,
    /// `NATPMP_RATE_LIMIT_MAX_PER_WINDOW` new-allocations / window,
    /// `NATPMP_QUOTA_PER_CLIENT_IP` ports/client).
    #[must_use]
    pub fn warren_default() -> Self {
        Self {
            range: (NATPMP_EXTERNAL_PORT_MIN, NATPMP_EXTERNAL_PORT_MAX),
            cooldown: Duration::from_secs(NATPMP_PORT_COOLDOWN_SECS),
            rate_limit_max: NATPMP_RATE_LIMIT_MAX_PER_WINDOW,
            rate_limit_window: Duration::from_secs(NATPMP_RATE_LIMIT_WINDOW_SECS),
            quota_per_client: NATPMP_QUOTA_PER_CLIENT_IP,
        }
    }
}

impl Default for AllocatorConfig {
    fn default() -> Self {
        Self::warren_default()
    }
}

/// Outcome of an [`Allocator::allocate_collecting`] call: the allocation
/// result **plus** every previously-active mapping the same call removed
/// as a side effect.
///
/// The two fields are independent on purpose. `evicted` carries the
/// entries dropped from the `active` map while serving this request -
/// expired mappings reaped by the lazy sweep, and a stale same-tuple
/// mapping reclaimed on a refresh - and the caller **must** tear down
/// the backend rule (nftables `delete element`) for every entry in it,
/// **on every path, including when `result` is `Err`**. The entries are
/// already gone from `active`, so skipping teardown leaks their DNAT
/// rule past its in-memory lifetime (the allocator↔nftables desync this
/// type exists to prevent). An earlier version returned
/// `Result<AllocateOutcome, _>` and dropped `evicted` whenever the
/// allocation itself failed (rate-limit / quota / exhaustion): the
/// swept entries' kernel rules leaked on exactly those error paths.
/// Folding the result into the struct guarantees the caller always sees
/// what to undo. No backend call is made under the allocator lock.
#[derive(Debug, Clone)]
pub struct AllocateOutcome {
    /// The allocation result: `Ok(allocation)` on success, or `Err` on a
    /// strict suggested-port rejection, rate-limit, quota, or
    /// exhaustion. Independent of `evicted` - tear that down regardless.
    pub result: Result<Allocation, NatPmpError>,
    /// Mappings removed from `active` as a side effect of this call,
    /// each requiring a matching backend teardown on every path.
    pub evicted: Vec<Allocation>,
}

/// External port allocator for `warrenguard-natpmp-server`.
///
/// Internal state (RAM only):
/// - `active`: `(external_port, proto) → Allocation`. Current source of
///   truth. Port ownership is CLIENT-level: at most one client holds a
///   given port number, but that client may hold both the TCP and the
///   UDP slot of it (dual-proto forwarding on one port).
/// - `cooldown`: recently released ports (FIFO ordered by release
///   instant + cooldown). A port in cooldown cannot be reallocated.
/// - `last_user_per_port`: `external_port → (last_client, expiry)`.
///   Prevents a port `N` from coming back to the same client on two
///   consecutive sessions (anti-predictable-rotation mitigation).
/// - `rate_limit_log`: `client_ip → sliding window of request
///   instants`. Rejects if > 5 allocations in the last 60 seconds.
/// - `abuse_quarantine_until`: ports closed after an abuse report
///   ([`Allocator::revoke_for_abuse`]), out of every client's reach until
///   the deadline, the previous tenant included.
pub struct Allocator {
    inner: Mutex<Inner>,
    range: (u16, u16),
    cooldown: Duration,
    rate_limit_max: usize,
    rate_limit_window: Duration,
    quota_per_client: usize,
    /// Groups the addresses of one tenant for the quota count. Unset
    /// counts per address, which is right for a deployer that gives one
    /// address per client and wrong for one that does not (see
    /// [`QuotaPeers`]).
    quota_peers: OnceLock<Arc<dyn QuotaPeers>>,
    /// Per-client budget, when the deployer sells one. Unset means every
    /// client gets `quota_per_client`.
    port_budget: OnceLock<Arc<dyn PortBudget>>,
    /// Tells a departed address from a live one, so a tenant may reclaim a
    /// pinned port from its own dead session. Unset refuses both (see
    /// [`LiveSessions`]).
    live_sessions: OnceLock<Arc<dyn LiveSessions>>,
    /// Told about every mapping the engine removes on its own decision (see
    /// [`ReleaseObserver`]). Unset reports nothing.
    release_observer: OnceLock<Arc<dyn ReleaseObserver>>,
    counters: AllocatorCounters,
}

/// Monotonic event tally exposed via [`Allocator::metrics`]. Each
/// counter only ever increments so a future `/metrics` exporter can
/// scrape it without an exclusive lock. The values are snapshotted
/// with `Relaxed` ordering: the counts may briefly drift across
/// concurrent threads, which is acceptable for ops dashboards.
#[derive(Default, Debug)]
struct AllocatorCounters {
    allocations: AtomicU64,
    releases: AtomicU64,
    evictions: AtomicU64,
    quota_exceeded: AtomicU64,
    rate_limited: AtomicU64,
    exhausted: AtomicU64,
    suggested_in_use: AtomicU64,
    reclaimed_from_departed_peer: AtomicU64,
    abuse_revocations: AtomicU64,
}

/// Snapshot of [`Allocator`] counters. Cheap to copy and stable
/// across versions: a future Prometheus exporter or admin JSON view
/// can read it and never trip on the internal mutex.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AllocatorMetrics {
    /// Successful allocations since boot.
    pub allocations_total: u64,
    /// Successful releases triggered by the client through a
    /// Map(lifetime=0) RFC §3.3.2 request or by an out-of-band
    /// eviction. Does NOT include the passive lazy expiry sweep:
    /// expired mappings are dropped from `active` and torn down at the
    /// backend, but they are not an explicit release event, so the
    /// `nftables` delete count is `releases_total` plus the number of
    /// expiry/refresh-reclaim teardowns.
    pub releases_total: u64,
    /// Forced releases triggered by an allowlist eviction
    /// (sub expired, admin revoke, etc.). Subset of
    /// `releases_total`; lets the admin separate organic churn
    /// from policy enforcement.
    pub evictions_total: u64,
    /// `allocate` attempts that hit the per-client quota.
    pub quota_exceeded_total: u64,
    /// `allocate` attempts that hit the per-source rate limit.
    pub rate_limited_total: u64,
    /// `allocate` attempts that failed because the port pool is
    /// full.
    pub exhausted_total: u64,
    /// `allocate` attempts that requested a specific external port
    /// (`suggested != 0`) that was unavailable to the client (held or
    /// cooled-down by a different client, or out of range). Under
    /// Warren's strict honour-or-error policy these are rejected with
    /// `SuggestedPortInUse` rather than silently reassigned.
    pub suggested_in_use_total: u64,
    /// Pinned ports taken back by a tenant from another address of its own
    /// whose session had departed. Counted apart from `allocations_total`
    /// because it is the only event that moves a port between two addresses,
    /// and an operator needs it to tell whether reconnects still lose their
    /// forward.
    pub reclaimed_from_departed_peer_total: u64,
    /// Ports taken off a tenant by [`Allocator::revoke_for_abuse`], one per
    /// port whatever the number of legs. A revoke that found the port free
    /// adds nothing.
    pub abuse_revocations_total: u64,
}

struct Inner {
    active: HashMap<(u16, Proto), Allocation>,
    /// Never later than the earliest `expires_at` in `active` (`None` when it
    /// is empty), so a request walks `active` for expired mappings only when
    /// one can have expired. Kept by [`Inner::insert_active`]; a removal leaves
    /// it earlier than needed, which costs one idle walk at most.
    next_expiry: Option<Instant>,
    cooldown_until: HashMap<u16, Instant>,
    /// Ports an operator closed after an abuse report, until when. Unlike
    /// `cooldown_until`, no tenant bypass lifts it (see
    /// [`Allocator::revoke_for_abuse`]).
    abuse_quarantine_until: HashMap<u16, Instant>,
    /// `external_port -> since when its current tenant has held it` (see
    /// [`RevokedAllocation::held_since`]). A released port keeps its entry for
    /// as long as its `last_user_per_port` entry runs, so the tenant taking it
    /// back carries it on; past that, [`Inner::trim_side_maps`] drops it
    /// within one request.
    held_since: HashMap<u16, Instant>,
    last_user_per_port: HashMap<u16, (Ipv4Addr, Instant)>,
    rate_limit_log: HashMap<Ipv4Addr, VecDeque<Instant>>,
}

impl Inner {
    /// Adds `alloc` to `active`. Every insertion goes through here, which is
    /// what keeps `next_expiry` a valid lower bound.
    fn insert_active(&mut self, alloc: Allocation) {
        self.next_expiry = Some(
            self.next_expiry
                .map_or(alloc.expires_at, |t| t.min(alloc.expires_at)),
        );
        self.active
            .insert((alloc.external_port, alloc.proto), alloc);
    }

    /// Moves every mapping expired at `now` from `active` to `evicted`, and
    /// arms the anti-inheritance cooldown of its port.
    fn sweep_expired(&mut self, now: Instant, cooldown: Duration, evicted: &mut Vec<Allocation>) {
        if self.next_expiry.is_none_or(|t| t > now) {
            return;
        }
        // Collect lazily-expired `(port, owner_ip, expires_at)` so their
        // anti-inheritance cooldown can be armed after the retain (the other
        // side maps cannot be touched while `active` is mutably borrowed here).
        let mut expired_ports: Vec<(u16, Ipv4Addr, Instant)> = Vec::new();
        let mut next_expiry: Option<Instant> = None;
        self.active.retain(|&(ext, _), alloc| {
            let keep = alloc.expires_at > now;
            if keep {
                next_expiry =
                    Some(next_expiry.map_or(alloc.expires_at, |t| t.min(alloc.expires_at)));
            } else {
                expired_ports.push((ext, alloc.internal_ip, alloc.expires_at));
                evicted.push(alloc.clone());
            }
            keep
        });
        self.next_expiry = next_expiry;
        // A lazily-expired lease (client crashed without sending delete) must
        // arm the SAME cooldown as an explicit release, or a DIFFERENT client
        // could grab the exact port the instant it lapses and inherit residual
        // inbound traffic. The cooldown is measured from the lease's EXPIRY,
        // not from `now` (the sweep time) - otherwise a client that simply
        // asks long after the lease lapsed would restart the cooldown clock and
        // be wrongly blocked. A long-dead entry whose cooldown already elapsed
        // adds nothing, so skip it. The owner can still reclaim its own port
        // via an explicit suggestion (`port_eligible` with a reclaim group),
        // which is exactly the case the cooldown is NOT meant to block. A
        // dual-proto pair expiring together arms once per leg; keep the later
        // deadline.
        for (ext, ip, expires_at) in expired_ports {
            let deadline = expires_at + cooldown;
            if deadline > now {
                let slot = self.cooldown_until.entry(ext).or_insert(deadline);
                if deadline > *slot {
                    *slot = deadline;
                }
                let last = self.last_user_per_port.entry(ext).or_insert((ip, deadline));
                if deadline > last.1 {
                    *last = (ip, deadline);
                }
            }
        }
    }

    /// Drops the side-map entries that have run out, which keeps the three
    /// maps bounded under client churn (the rate-limit log would otherwise
    /// keep an empty entry for every client that ever asked). Every reader
    /// checks expiry itself, so this changes no decision.
    fn trim_side_maps(&mut self, now: Instant, rate_window: Duration) {
        self.cooldown_until.retain(|_, expiry| *expiry > now);
        self.abuse_quarantine_until
            .retain(|_, expiry| *expiry > now);
        let active = &self.active;
        let last_user = &self.last_user_per_port;
        self.held_since.retain(|port, _| {
            active.contains_key(&(*port, Proto::Tcp))
                || active.contains_key(&(*port, Proto::Udp))
                || last_user.get(port).is_some_and(|(_, expiry)| *expiry > now)
        });
        self.last_user_per_port
            .retain(|_, (_, expiry)| *expiry > now);
        self.rate_limit_log.retain(|_, log| {
            while log
                .front()
                .is_some_and(|t| now.duration_since(*t) > rate_window)
            {
                log.pop_front();
            }
            !log.is_empty()
        });
    }
}

/// One MAP request, as [`Allocator::try_allocate`] decides it.
#[derive(Clone, Copy)]
struct MapRequest {
    client_ip: Ipv4Addr,
    proto: Proto,
    internal_port: u16,
    suggested: u16,
    lifetime: Duration,
    now: Instant,
}

/// What the deployer's callbacks answered for one request, gathered with the
/// allocator lock released. `None` is "not asked yet".
struct DeployerAnswers {
    /// Every address of the requester's tenant, the requester included.
    tenant: Option<HashSet<Ipv4Addr>>,
    /// Ports the requester's tenant may hold.
    budget: Option<usize>,
    /// The holder asked about, and whether it had a live session.
    holder_live: Option<(Ipv4Addr, bool)>,
}

/// An answer [`Allocator::try_allocate`] cannot decide without.
#[derive(Clone, Copy)]
enum Question {
    /// The requester's tenant ([`QuotaPeers`]).
    Tenant,
    /// The tenant and its budget ([`QuotaPeers`], [`PortBudget`]), which the
    /// quota check needs together.
    QuotaInputs,
    /// Whether this holder of the suggested port has a live session
    /// ([`LiveSessions`]).
    HolderLive(Ipv4Addr),
}

/// Where one pass of [`Allocator::try_allocate`] ended.
enum Step {
    Done(Result<Allocation, NatPmpError>),
    Ask(Question),
}

impl Allocator {
    /// Creates an allocator with the Warren defaults (range
    /// 49152-65535, 5 min cooldown, 5/min/source rate limit, 1
    /// port/client quota).
    #[must_use]
    pub fn new() -> Self {
        Self::from_config(AllocatorConfig::warren_default())
    }

    /// Builds the allocator with the legacy four-argument shape.
    /// Kept for the pre-quota test fleet that calls into it with a
    /// tight pool range or aggressive rate limit; new callers
    /// should prefer [`Self::from_config`] which accepts the full
    /// [`AllocatorConfig`] (including the per-client quota).
    ///
    /// The quota defaults to `usize::MAX` here so the legacy tests
    /// keep observing their original semantics: only the explicit
    /// quota tests exercise the new cap.
    #[must_use]
    pub fn with_config(
        range: (u16, u16),
        cooldown: Duration,
        rate_limit_max: usize,
        rate_limit_window: Duration,
    ) -> Self {
        Self::from_config(AllocatorConfig {
            range,
            cooldown,
            rate_limit_max,
            rate_limit_window,
            quota_per_client: usize::MAX,
        })
    }

    /// Builds the allocator from a full [`AllocatorConfig`]. Use
    /// this for the quota-aware setup; the legacy `with_config`
    /// stays for backward compatibility with the pre-quota tests.
    #[must_use]
    pub fn from_config(config: AllocatorConfig) -> Self {
        assert!(
            config.range.0 <= config.range.1,
            "port range must be non-empty"
        );
        Self {
            inner: Mutex::new(Inner {
                active: HashMap::new(),
                next_expiry: None,
                cooldown_until: HashMap::new(),
                abuse_quarantine_until: HashMap::new(),
                held_since: HashMap::new(),
                last_user_per_port: HashMap::new(),
                rate_limit_log: HashMap::new(),
            }),
            range: config.range,
            cooldown: config.cooldown,
            rate_limit_max: config.rate_limit_max,
            rate_limit_window: config.rate_limit_window,
            quota_per_client: config.quota_per_client,
            quota_peers: OnceLock::new(),
            port_budget: OnceLock::new(),
            live_sessions: OnceLock::new(),
            release_observer: OnceLock::new(),
            counters: AllocatorCounters::default(),
        }
    }

    /// Count the port quota per TENANT rather than per address, using
    /// `peers` to group the addresses one tenant holds. See [`QuotaPeers`]
    /// for why a deployer needs this. Without it the quota stays per
    /// address, which is the correct reading only when a client can never
    /// hold two addresses at once.
    ///
    /// Wired once, at startup: the allocator is usually already behind an
    /// `Arc` (a backend owns it) by the time the deployer has a session
    /// registry to answer with. A later call is ignored and returns
    /// `false`, so a second wiring can never silently loosen the budget.
    pub fn set_quota_peers(&self, peers: Arc<dyn QuotaPeers>) -> bool {
        self.quota_peers.set(peers).is_ok()
    }

    /// Take the per-client port budget from `budget` rather than from the
    /// configured quota, for a deployer whose clients do not all buy the same
    /// number of ports. See [`PortBudget`]; an address it does not answer for
    /// keeps the configured quota.
    ///
    /// Wired once, at startup, like [`Self::set_quota_peers`]: a later call is
    /// ignored and returns `false`, so a second wiring can never quietly widen
    /// a budget.
    pub fn set_port_budget(&self, budget: Arc<dyn PortBudget>) -> bool {
        self.port_budget.set(budget).is_ok()
    }

    /// Read liveness from `sessions`, so a tenant may take a pinned port back
    /// from an address of its own that no longer holds a session. See
    /// [`LiveSessions`]; unwired, no such reclaim is ever granted.
    ///
    /// Wired once, at startup, like [`Self::set_quota_peers`]: a later call is
    /// ignored and returns `false`, so a second wiring can never widen what a
    /// client may take.
    pub fn set_live_sessions(&self, sessions: Arc<dyn LiveSessions>) -> bool {
        self.live_sessions.set(sessions).is_ok()
    }

    /// Report to `observer` every mapping the engine removes on its own
    /// decision. See [`ReleaseObserver`] for what is and is not reported.
    ///
    /// Wired once, at startup, like [`Self::set_quota_peers`]: a later call is
    /// ignored and returns `false`, so a second wiring can never orphan what
    /// the first observer holds.
    pub fn set_release_observer(&self, observer: Arc<dyn ReleaseObserver>) -> bool {
        self.release_observer.set(observer).is_ok()
    }

    /// Hands `removed` to the release observer, if any. Called with the lock
    /// released.
    fn report_released(&self, removed: &[Allocation]) {
        if removed.is_empty() {
            return;
        }
        if let Some(observer) = self.release_observer.get() {
            observer.released(removed);
        }
    }

    /// Snapshot of the monotonic event counters. Useful for ops
    /// dashboards (Prometheus exporter, admin JSON view) and tests
    /// that assert on behavior end-to-end without prying into the
    /// allocator's private state.
    #[must_use]
    pub fn metrics(&self) -> AllocatorMetrics {
        AllocatorMetrics {
            allocations_total: self.counters.allocations.load(Ordering::Relaxed),
            releases_total: self.counters.releases.load(Ordering::Relaxed),
            evictions_total: self.counters.evictions.load(Ordering::Relaxed),
            quota_exceeded_total: self.counters.quota_exceeded.load(Ordering::Relaxed),
            rate_limited_total: self.counters.rate_limited.load(Ordering::Relaxed),
            exhausted_total: self.counters.exhausted.load(Ordering::Relaxed),
            suggested_in_use_total: self.counters.suggested_in_use.load(Ordering::Relaxed),
            reclaimed_from_departed_peer_total: self
                .counters
                .reclaimed_from_departed_peer
                .load(Ordering::Relaxed),
            abuse_revocations_total: self.counters.abuse_revocations.load(Ordering::Relaxed),
        }
    }

    /// Allocates an external port for `client_ip`, protocol `proto`,
    /// with the given lifetime. `suggested` != 0 → try that port
    /// first; otherwise random pick in the range.
    ///
    /// Lifetime is clamped to `[NATPMP_LIFETIME_MIN_SECS,
    /// NATPMP_LIFETIME_MAX_SECS]` (RFC 6886 §3.3).
    ///
    /// # Errors
    ///
    /// - [`NatPmpError::RateLimited`]: `client_ip` exceeded
    ///   `5 alloc/min`.
    /// - [`NatPmpError::Exhausted`]: no free port in the range.
    pub fn allocate(
        &self,
        client_ip: Ipv4Addr,
        proto: Proto,
        internal_port: u16,
        suggested: u16,
        lifetime_secs: u32,
    ) -> Result<Allocation, NatPmpError> {
        self.allocate_at(
            client_ip,
            proto,
            internal_port,
            suggested,
            lifetime_secs,
            Instant::now(),
        )
    }

    /// Variant of [`Self::allocate`] with an injectable `now`. Used
    /// by tests to simulate cooldown / rate-limit expiry without a
    /// real clock.
    ///
    /// `internal_port` is propagated through to the `Allocation`
    /// (using it instead of the external port is required so the
    /// nftables DNAT works correctly when the client uses
    /// internal != external).
    ///
    /// # Errors
    ///
    /// See [`Self::allocate`].
    pub fn allocate_at(
        &self,
        client_ip: Ipv4Addr,
        proto: Proto,
        internal_port: u16,
        suggested: u16,
        lifetime_secs: u32,
        now: Instant,
    ) -> Result<Allocation, NatPmpError> {
        // The plain (non-collecting) entry point discards `evicted`: it
        // is for the pure-RAM stub backend and tests that do not mirror
        // into kernel state, so there is nothing to tear down.
        self.allocate_at_collecting(
            client_ip,
            proto,
            internal_port,
            suggested,
            lifetime_secs,
            now,
        )
        .result
    }

    /// Variant of [`Self::allocate`] that also returns the entries this
    /// call removed from the active map (see [`AllocateOutcome`]).
    ///
    /// Backends that mirror the allocation into kernel state (the
    /// nftables DNAT map) **must** use this and tear down the matching
    /// rule for every `evicted` entry - even when
    /// [`AllocateOutcome::result`] is `Err` - otherwise expired or
    /// port-changed mappings leak their DNAT rule. The plain
    /// [`Self::allocate`] is kept for the pure-RAM stub and for tests
    /// that do not care about backend teardown.
    ///
    /// The allocation outcome (success or the specific failure) is in
    /// [`AllocateOutcome::result`]; this method itself never returns
    /// `Err` because the caller must inspect `evicted` regardless.
    pub fn allocate_collecting(
        &self,
        client_ip: Ipv4Addr,
        proto: Proto,
        internal_port: u16,
        suggested: u16,
        lifetime_secs: u32,
    ) -> AllocateOutcome {
        self.allocate_at_collecting(
            client_ip,
            proto,
            internal_port,
            suggested,
            lifetime_secs,
            Instant::now(),
        )
    }

    /// Variant of [`Self::allocate_collecting`] with an injectable
    /// `now`. The allocation outcome is in [`AllocateOutcome::result`];
    /// `evicted` must be torn down by the caller on every path.
    ///
    /// The deployer callbacks ([`QuotaPeers`], [`PortBudget`],
    /// [`LiveSessions`]) run with the allocator lock released: the decision
    /// runs under the lock until it needs an answer it does not have yet,
    /// releases the lock, asks, and runs again from the top against whatever
    /// the table holds by then. Each question is asked at most once per
    /// request, so a request takes the lock at most four times.
    pub fn allocate_at_collecting(
        &self,
        client_ip: Ipv4Addr,
        proto: Proto,
        internal_port: u16,
        suggested: u16,
        lifetime_secs: u32,
        now: Instant,
    ) -> AllocateOutcome {
        let request = MapRequest {
            client_ip,
            proto,
            internal_port,
            suggested,
            lifetime: clamp_lifetime(lifetime_secs),
            now,
        };
        let mut answers = self.unasked(client_ip);
        let mut evicted: Vec<Allocation> = Vec::new();
        let mut first_pass = true;
        loop {
            let step = {
                let mut g = self.inner.lock();
                if first_pass {
                    g.trim_side_maps(now, self.rate_limit_window);
                    first_pass = false;
                }
                self.try_allocate(&mut g, &request, &answers, &mut evicted)
            };
            match step {
                Step::Done(result) => {
                    self.report_evicted(&evicted, result.as_ref().ok());
                    return AllocateOutcome { result, evicted };
                }
                Step::Ask(question) => self.ask(question, client_ip, &mut answers),
            }
        }
    }

    /// Reports what an allocation removed, except the mapping it re-granted in
    /// place: a renewal that keeps its port, same address and same slot, never
    /// stopped existing.
    fn report_evicted(&self, evicted: &[Allocation], granted: Option<&Allocation>) {
        if self.release_observer.get().is_none() {
            return;
        }
        let removed: Vec<Allocation> = evicted
            .iter()
            .filter(|e| {
                granted.is_none_or(|g| {
                    (e.external_port, e.proto, e.internal_ip)
                        != (g.external_port, g.proto, g.internal_ip)
                })
            })
            .cloned()
            .collect();
        self.report_released(&removed);
    }

    /// The answers a request starts with: the callbacks the deployer did not
    /// wire are answered by their defaults, so they are never asked for.
    fn unasked(&self, client_ip: Ipv4Addr) -> DeployerAnswers {
        DeployerAnswers {
            tenant: self
                .quota_peers
                .get()
                .is_none()
                .then(|| HashSet::from([client_ip])),
            budget: self
                .port_budget
                .get()
                .is_none()
                .then_some(self.quota_per_client),
            holder_live: None,
        }
    }

    /// Asks the deployer `question`. Runs with the allocator lock released.
    fn ask(&self, question: Question, client_ip: Ipv4Addr, answers: &mut DeployerAnswers) {
        let tenant = || match self.quota_peers.get() {
            Some(peers) => peers
                .peer_addresses(client_ip)
                .into_iter()
                .chain(std::iter::once(client_ip))
                .collect(),
            None => HashSet::from([client_ip]),
        };
        match question {
            Question::Tenant => answers.tenant = Some(tenant()),
            Question::QuotaInputs => {
                if answers.tenant.is_none() {
                    answers.tenant = Some(tenant());
                }
                if answers.budget.is_none() {
                    answers.budget = Some(self.tenant_budget(client_ip, answers.tenant.as_ref()));
                }
            }
            Question::HolderLive(holder) => {
                // Unwired liveness is never asked; answering "live" keeps the
                // refusal every deployer had before it was wired.
                let live = self
                    .live_sessions
                    .get()
                    .is_none_or(|sessions| sessions.has_live_session(holder));
                answers.holder_live = Some((holder, live));
            }
        }
    }

    /// The ports `client_ip`'s tenant may hold together: what each of its
    /// addresses bought, since the quota counts the ports of every one of
    /// them. Read for the requesting address alone, a tenant on two addresses
    /// was refused a port its second address had paid for whenever the first
    /// still held its own: a client back on a new address after a crash
    /// waited for the orphan reaper (about a minute) for a port it had
    /// bought. Each answer is the budget one address bought, so the sum
    /// buys nothing the addresses did not.
    ///
    /// An address the deployer does not answer for keeps the configured
    /// quota, as before, and an unanswered peer adds nothing. Runs with the
    /// allocator lock released, like every deployer callback.
    fn tenant_budget(&self, client_ip: Ipv4Addr, tenant: Option<&HashSet<Ipv4Addr>>) -> usize {
        let Some(budget) = self.port_budget.get() else {
            return self.quota_per_client;
        };
        let Some(own) = budget.budget_for(client_ip) else {
            return self.quota_per_client;
        };
        tenant
            .into_iter()
            .flatten()
            .filter(|peer| **peer != client_ip)
            .filter_map(|peer| budget.budget_for(*peer))
            .fold(own, usize::saturating_add)
    }

    /// One pass of the allocation decision under the lock. Everything it
    /// changes before it returns [`Step::Ask`] is idempotent (the expiry
    /// sweep, the rate-window trims), so the pass that follows the answer
    /// decides as if it had run in one go.
    fn try_allocate(
        &self,
        g: &mut Inner,
        request: &MapRequest,
        answers: &DeployerAnswers,
        evicted: &mut Vec<Allocation>,
    ) -> Step {
        let MapRequest {
            client_ip,
            proto,
            internal_port,
            suggested,
            lifetime,
            now,
        } = *request;

        // Lazy sweep of expired allocations FIRST, so every check below
        // (the strict suggested-port pre-check included) sees only live
        // entries and the expiry cooldown armed here is consulted
        // uniformly by the suggestion and random-pick paths. Sweeping on
        // a path that later rejects is harmless: the entries were dead
        // either way and the caller tears down `evicted` on every path.
        // Without the sweep, ports stay RAM-occupied past their lifetime
        // and the pool ends in guaranteed exhaustion (clients that crash
        // without sending a delete-mapping). Entries this call removes
        // from `active` go to `evicted`, which EVERY return path - the
        // error returns included - hands back for backend teardown.
        g.sweep_expired(now, self.cooldown, evicted);

        // A port under abuse quarantine is nobody's to pin, its former tenant
        // least of all. The suggestion is dropped and the request is served
        // like one without a preference: a refresh keeps the port the client
        // already holds, a new request gets a fresh one. This is the one
        // exception to the strict honouring below, because refusing would
        // leave a pinned forward failing at every renewal for the whole
        // quarantine.
        let suggested = if g
            .abuse_quarantine_until
            .get(&suggested)
            .is_some_and(|until| *until > now)
        {
            0
        } else {
            suggested
        };

        // Strict honouring of an explicit suggestion. RFC 6886 §3.3
        // permits the server to grant a different port, but Warren's UX
        // pins the requested port: the user typed a specific public
        // port, so we either grant exactly that port or fail with
        // `SuggestedPortInUse` - we never silently substitute a random
        // port, which the UI cannot distinguish from success and which
        // confused users who pinned a port (it appeared to "work" on a
        // different port, then "fix itself" on the next renewal).
        //
        // Checked BEFORE anything mutates `active`, so a rejection leaves the
        // client's current mapping (and its backend DNAT rule) untouched: a
        // live port-change to an unavailable port fails cleanly and the
        // existing mapping keeps working.
        // Port ownership is client-level: a port live-held by another
        // client is never grantable, whatever the proto; a port
        // live-held by THIS client grants its free proto slot (the
        // dual-proto companion) or the same-tuple refresh.
        let mut reclaim_from_departed_peer = false;
        if suggested != 0 {
            // Everything decidable from the allocator's own maps, so the
            // ordinary request never pays for a deployer callback.
            let owner_allows = port_owner(g, suggested).is_none_or(|owner| owner == client_ip);
            let cheap_grantable = port_in_range(suggested, self.range)
                && owner_allows
                && match g.active.get(&(suggested, proto)) {
                    // Live entry in this exact slot: only the owner's
                    // same-tuple refresh may re-grant it.
                    Some(a) => a.internal_ip == client_ip && a.internal_port == internal_port,
                    // Slot free: fine when the client already owns the
                    // port through the other proto, else the port must
                    // be fully eligible, allowing the tenant to reclaim
                    // its OWN pinned port (the cooldown only guards
                    // against a *different* client inheriting residual
                    // traffic). The tenant grouping is asked for only when
                    // this port actually carries a live previous-user entry,
                    // since that is the only clause it can change.
                    None => {
                        port_owner(g, suggested).is_some() || {
                            let group = if g
                                .last_user_per_port
                                .get(&suggested)
                                .is_some_and(|(_, expiry)| *expiry > now)
                            {
                                let Some(tenant) = &answers.tenant else {
                                    return Step::Ask(Question::Tenant);
                                };
                                Some(tenant)
                            } else {
                                None
                            };
                            port_eligible(g, suggested, client_ip, now, group)
                        }
                    }
                };

            // A suggested port still held by ANOTHER address of the same
            // tenant, whose session is gone: this is one payer reconnecting
            // onto a new inner address, and refusing it kept a pinned forward
            // dead for the whole reaper grace plus cooldown (2026-07-30).
            // Gated on the holder having NO live session, so two live devices
            // of one wallet still cannot take each other's port. Unwired
            // liveness answers "unknown" and refuses, i.e. the behaviour every
            // deployer had before.
            //
            // Both verdicts it needs are deployer callbacks that scan live
            // sessions, and the request that reaches them is exactly the one
            // an attacker replays to enumerate other tenants' ports. So the
            // per-source budget is read first (not consumed): a source out of
            // budget is refused below with `RateLimited` having cost the
            // deployer nothing, which is what keeps the limiter in front of
            // that work instead of behind it.
            if !cheap_grantable
                && port_in_range(suggested, self.range)
                && let Some(holder) = port_owner(g, suggested)
                && holder != client_ip
                && self.live_sessions.get().is_some()
                && within_rate_budget(
                    g,
                    client_ip,
                    now,
                    self.rate_limit_window,
                    self.rate_limit_max,
                )
            {
                // The holder the answer names may have changed hands while the
                // lock was released; an answer about another address says
                // nothing about this one, so the reclaim is refused.
                let holder_departed = match answers.holder_live {
                    Some((asked, live)) => asked == holder && !live,
                    None => return Step::Ask(Question::HolderLive(holder)),
                };
                reclaim_from_departed_peer = holder_departed && {
                    let Some(tenant) = &answers.tenant else {
                        return Step::Ask(Question::Tenant);
                    };
                    tenant.contains(&holder)
                };
            }

            // A reclaimed port is actively allocated, hence in range, and its
            // holder is another address: the two clauses `cheap_grantable`
            // failed on are exactly the ones the reclaim overrides.
            let grantable = cheap_grantable || reclaim_from_departed_peer;
            if !grantable {
                // Throttle the suggested-port occupancy oracle: a rejected
                // suggestion from a NON-owner (the owner's own refresh hits
                // grantable=true above and never reaches here) is a probe of
                // another client's port; charge it against the per-source rate
                // limit so an attacker cannot enumerate the live allocation
                // table at line rate for free and target other tenants' ports.
                let log = g.rate_limit_log.entry(client_ip).or_default();
                while log
                    .front()
                    .is_some_and(|t| now.duration_since(*t) > self.rate_limit_window)
                {
                    log.pop_front();
                }
                if log.len() >= self.rate_limit_max {
                    self.counters.rate_limited.fetch_add(1, Ordering::Relaxed);
                    let retry_after_secs = log
                        .front()
                        .map(|t| window_reset_secs(self.rate_limit_window, now.duration_since(*t)))
                        .unwrap_or(0);
                    return Step::Done(Err(NatPmpError::RateLimited {
                        client: client_ip,
                        retry_after_secs,
                    }));
                }
                log.push_back(now);
                self.counters
                    .suggested_in_use
                    .fetch_add(1, Ordering::Relaxed);
                return Step::Done(Err(NatPmpError::SuggestedPortInUse(suggested)));
            }
        }

        // A refresh = a still-live mapping for the SAME
        // (client_ip, internal_port, proto) tuple (the expiry sweep above
        // already dropped dead ones). Renewals and re-applying an
        // unchanged port are refreshes; they neither count against nor
        // are blocked by the per-source rate limit. Without this, a
        // client holding N ports (multi-port) would spend its whole
        // rate-limit budget just keeping them alive - the limit is meant
        // to throttle NEW allocations / port changes, not steady-state
        // renewals.
        let same_tuple: Vec<(u16, Proto)> = g
            .active
            .iter()
            .filter(|(key, a)| {
                key.1 == proto && a.internal_ip == client_ip && a.internal_port == internal_port
            })
            .map(|(key, _)| *key)
            .collect();
        let is_refresh = !same_tuple.is_empty();
        // The rate limit throttles NEW port acquisition. An explicit
        // suggestion for a port this client already live-owns (the
        // dual-proto companion, or a re-add after a single-leg release)
        // acquires no new port number, so it is exempt like a refresh -
        // otherwise mapping TCP+UDP pairs would cost double budget.
        let owns_suggested_port =
            suggested != 0 && port_owner(g, suggested).is_some_and(|owner| owner == client_ip);
        let acquires_new_port = !is_refresh && !owns_suggested_port;

        // Rate limit (NEW port acquisitions only): trim the window then
        // check (do not increment yet). Incrementing before `pick_port`
        // would consume a slot on `Exhausted` failure, and a client
        // racing against a full pool would end up permanently
        // `RateLimited` (self-reinforcing DoS).
        if acquires_new_port {
            let log = g.rate_limit_log.entry(client_ip).or_default();
            while log
                .front()
                .is_some_and(|t| now.duration_since(*t) > self.rate_limit_window)
            {
                log.pop_front();
            }
            if log.len() >= self.rate_limit_max {
                self.counters.rate_limited.fetch_add(1, Ordering::Relaxed);
                // Retry-after = time until the oldest in-window entry
                // falls out of the window, freeing one slot. The log is
                // non-empty here (len >= max >= 1), so `front()` exists.
                let retry_after_secs = log
                    .front()
                    .map(|t| window_reset_secs(self.rate_limit_window, now.duration_since(*t)))
                    .unwrap_or(0);
                return Step::Done(Err(NatPmpError::RateLimited {
                    client: client_ip,
                    retry_after_secs,
                }));
            }
        }

        // Everything below may mutate `active`, so every answer it needs is
        // gathered first. The budget belongs to whoever pays for it, which
        // is the tenant behind the address, not the address.
        let (Some(tenant), Some(budget)) = (&answers.tenant, answers.budget) else {
            return Step::Ask(Question::QuotaInputs);
        };

        // RFC 6886 §3.3 refresh semantics + orphan self-heal: a MAP
        // request for a `(client_ip, internal_port, proto)` tuple that
        // is ALREADY mapped is a REFRESH, not a brand-new allocation.
        // Drop the existing entry (entries - defensive against any
        // historical duplicate) BEFORE the quota check so that:
        //
        //  (a) the refresh does not count against the per-client quota
        //      (otherwise a quota-saturated client could never renew its
        //      own mappings - it would always see QuotaExceeded);
        //  (b) the client may change the suggested external port
        //      across refreshes (we re-run pick_port below);
        //  (c) a stale mapping left by a client that crashed /
        //      reconnected without releasing (orphan) is reclaimed by
        //      the same client's next MAP, instead of the client being
        //      locked out with OutOfResources until the old lease
        //      expires (~1 h). This is the path that unblocks a user
        //      whose tunnel dropped mid-mapping and reconnected with
        //      the same deterministic tunnel IP.
        //
        // We deliberately do NOT register a cooldown / anti-rotation
        // entry for the reclaimed port: the same client is the one
        // re-requesting, so penalising it would defeat the refresh.
        //
        // Remember the port this client most recently held for the
        // tuple, so a refresh that carries no explicit suggestion can
        // reuse it (port stability across renewals - see below).
        let mut previously_held: Option<u16> = None;
        for key in same_tuple {
            if let Some(removed) = g.active.remove(&key) {
                previously_held = Some(key.0);
                // Refresh that moves to a different external port: the
                // old port's DNAT element must be deleted by the
                // backend, or it lingers forwarding to the client
                // forever. When the refresh keeps the same port it is
                // re-granted below and re-added; deleting then re-adding
                // the same element keeps the kernel map authoritative.
                evicted.push(removed);
            }
        }

        // Per-client quota, counted on distinct live PORT NUMBERS (after
        // the refresh-reclaim above), not entries: a TCP+UDP pair on one
        // port consumes one quota slot. Releasing a port restores a slot
        // immediately so a legitimate client can rotate ports without
        // waiting on the global cooldown. A request that lands on a port
        // the client already holds (explicit companion suggestion, or a
        // dual-proto leg refreshing onto its own port) adds no port and
        // is quota-free; only a genuinely new port number is refused
        // once the client holds `NATPMP_QUOTA_PER_CLIENT_IP` (currently
        // 5) of them.
        let held_ports: HashSet<u16> = g
            .active
            .iter()
            .filter(|(_, a)| tenant.contains(&a.internal_ip))
            .map(|(key, _)| key.0)
            .collect();
        // A request landing on a port the tenant already held before this call
        // acquires none, so it is quota-free: the dual-proto companion
        // suggestion, and the renewal whose own mapping this call dropped a
        // few lines above, which is exactly why `held_ports` no longer shows
        // it. Reading only `held_ports` missed that second case, so a renewal
        // failed with `QuotaExceeded` whenever the answered budget was
        // smaller than what the tenant holds, having already dropped the
        // mapping it was renewing: the client lost the forward on the request
        // meant to keep it, every cycle.
        let reuses_held_port = if suggested != 0 {
            held_ports.contains(&suggested) || previously_held == Some(suggested)
        } else {
            previously_held.is_some()
        };
        if !reuses_held_port && held_ports.len() >= budget {
            self.counters.quota_exceeded.fetch_add(1, Ordering::Relaxed);
            return Step::Done(Err(NatPmpError::QuotaExceeded(client_ip)));
        }

        // Taking a pinned port back from the tenant's own departed address
        // moves the WHOLE port: ownership is client-level, so leaving the
        // companion proto on the dead address would split one port between
        // two owners and leave its DNAT rule pointing at an address nothing
        // routes to. Those entries ride `evicted` like any other reclaim, and
        // the backend deletes before it adds.
        //
        // Done AFTER the last refusal path, and after the quota count that
        // reads `active`. Removing first both destroyed the mapping on a
        // request that then failed (the tenant lost its DNAT rule AND its
        // port) and hid the port from `held_ports`, so a per-address budget
        // smaller than what the tenant holds turned the reconnect the reclaim
        // exists to serve into `QuotaExceeded`. A reclaim acquires no new port
        // number for the tenant, so counting it is wrong in both directions.
        if reclaim_from_departed_peer {
            self.counters
                .reclaimed_from_departed_peer
                .fetch_add(1, Ordering::Relaxed);
            for slot in [Proto::Tcp, Proto::Udp] {
                if let Some(removed) = g.active.remove(&(suggested, slot)) {
                    evicted.push(removed);
                }
            }
        }

        // Port choice.
        // - An explicit suggestion was already validated as grantable
        //   by the strict pre-check at the top of this function, and the
        //   refresh-reclaim since then only ever FREED slots (never made
        //   it ineligible), so we grant it verbatim. No random fallback:
        //   strict honour-or-error.
        // - With no suggestion, reuse the port the client just held on a
        //   refresh so the public mapping stays stable across the
        //   ~30 min renewal cycle (RFC 6886 refresh semantics), else
        //   pick a random free port.
        let port = if suggested != 0 {
            suggested
        } else {
            match pick_port(
                g,
                self.range,
                proto,
                previously_held.unwrap_or(0),
                client_ip,
                now,
            ) {
                Some(p) => p,
                None => {
                    self.counters.exhausted.fetch_add(1, Ordering::Relaxed);
                    return Step::Done(Err(NatPmpError::Exhausted));
                }
            }
        };

        // Allocation succeeded: register a rate-limit slot ONLY for a
        // genuinely-new port acquisition (refreshes and same-port
        // companion protos are exempt - see `acquires_new_port` above -
        // so steady-state renewals of many held ports never erode the
        // budget).
        if acquires_new_port {
            g.rate_limit_log
                .entry(client_ip)
                .or_default()
                .push_back(now);
        }

        // The holding goes on when the port never left this tenant: the
        // request renews the mapping this call dropped, adds a leg next to one
        // the client still holds, takes the port over from a departed address
        // of its own, or takes back the port it released (or let lapse) while
        // the cooldown kept it from everyone else. Anything else starts one
        // now.
        let back_to_its_tenant = g
            .last_user_per_port
            .get(&port)
            .is_some_and(|(prev, expiry)| {
                *expiry > now
                    && (*prev == client_ip
                        || answers
                            .tenant
                            .as_ref()
                            .is_some_and(|tenant| tenant.contains(prev)))
            });
        let holding_goes_on = previously_held == Some(port)
            || reclaim_from_departed_peer
            || port_owner(g, port) == Some(client_ip)
            || back_to_its_tenant;
        let since = match g.held_since.get(&port) {
            Some(since) if holding_goes_on => *since,
            _ => now,
        };
        g.held_since.insert(port, since);

        let alloc = Allocation {
            external_port: port,
            internal_ip: client_ip,
            internal_port,
            proto,
            expires_at: now + lifetime,
        };
        g.insert_active(alloc.clone());
        self.counters.allocations.fetch_add(1, Ordering::Relaxed);
        Step::Done(Ok(alloc))
    }

    /// Releases an allocation. Starts the port cooldown and records
    /// `last_user_per_port` to block immediate return to the same
    /// client.
    ///
    /// # Errors
    ///
    /// No visible error; release is best-effort (an unknown port is
    /// silently ignored, conforming to RFC §3.3.2).
    ///
    /// # Warning
    ///
    /// Releases whatever currently holds the `(external_port, proto)` slot
    /// with NO `internal_ip` owner check. This is safe today only because the
    /// single client-reachable release path is `release_by_client`
    /// (owner-scoped, RFC `lifetime=0`). NEVER call this with an
    /// attacker-influenced port, or one client could tear down another
    /// client's mapping (cross-tenant).
    pub fn release(&self, alloc: &Allocation) {
        self.release_at(alloc, Instant::now());
    }

    /// Variant with an injectable `now`.
    pub fn release_at(&self, alloc: &Allocation, now: Instant) {
        let mut g = self.inner.lock();
        let Some(removed) = g.active.remove(&(alloc.external_port, alloc.proto)) else {
            return;
        };
        g.cooldown_until
            .insert(alloc.external_port, now + self.cooldown);
        // Anti-rotation expires with the cooldown: past that, the
        // same client may re-request the same port (no permanent
        // penalty).
        g.last_user_per_port.insert(
            alloc.external_port,
            (alloc.internal_ip, now + self.cooldown),
        );
        drop(g);
        self.counters.releases.fetch_add(1, Ordering::Relaxed);
        // What was actually in the slot, which is what a deployer bound to.
        self.report_released(std::slice::from_ref(&removed));
    }

    /// Releases a mapping identified by `(client_ip, internal_port,
    /// proto)`. Conforms to RFC 6886 §3.3.2: a Map request with
    /// `lifetime=0` carries the client's `internal_port` (the port it
    /// bound on its socket) - the server does the internal lookup to
    /// find the associated `external_port`, then releases the
    /// mapping.
    ///
    /// Lookup must be by `internal_port`: looking up by
    /// `external_port` would only work by accident when
    /// internal == external (when the client passes `suggested ==
    /// bind`). The RFC semantics is internal-port lookup.
    ///
    /// Returns `Some(alloc)` iff a matching mapping was found AND
    /// belonged to the client requesting deletion. Otherwise `None`
    /// (silent no-op so we do not leak the existence of a mapping
    /// owned by another client). The `Allocation` is useful for the
    /// caller (e.g. nftables backend) to recover the `external_port`
    /// to pass to `delete element`.
    pub fn release_by_client(
        &self,
        client_ip: Ipv4Addr,
        internal_port: u16,
        proto: Proto,
    ) -> Option<Allocation> {
        self.release_by_client_at(client_ip, internal_port, proto, Instant::now())
    }

    /// Variant of [`Self::release_by_client`] with an injectable
    /// `now`.
    pub fn release_by_client_at(
        &self,
        client_ip: Ipv4Addr,
        internal_port: u16,
        proto: Proto,
        now: Instant,
    ) -> Option<Allocation> {
        let mut g = self.inner.lock();
        // Find the external_port for (client_ip, internal_port,
        // proto). Linear in N=active mappings; OK for N < a few
        // thousand, otherwise add a reverse index later.
        let key = g.active.iter().find_map(|(key, a)| {
            (key.1 == proto && a.internal_ip == client_ip && a.internal_port == internal_port)
                .then_some(*key)
        })?;
        let alloc = g.active.remove(&key).expect("checked above");
        g.cooldown_until.insert(key.0, now + self.cooldown);
        g.last_user_per_port
            .insert(key.0, (alloc.internal_ip, now + self.cooldown));
        drop(g);
        self.counters.releases.fetch_add(1, Ordering::Relaxed);
        self.report_released(std::slice::from_ref(&alloc));
        Some(alloc)
    }

    /// Current number of active mappings (useful for metrics and
    /// tests).
    #[must_use]
    pub fn active_count(&self) -> usize {
        self.inner.lock().active.len()
    }

    /// Reinstates mappings saved by a previous process of this same
    /// allocator (exit hot-swap persistence). Each entry goes back into
    /// the active table unless it has expired or its external port is
    /// already held (first-wins). No quota or rate-limit charge: these
    /// grants were already paid for before the restart. The previous
    /// owner is re-armed in the anti-rotation map so owner-reclaim
    /// semantics survive the restart. Returns the entries actually
    /// reinstated so a backend can mirror exactly those into the
    /// kernel. No range validation: entries come from a prior run of
    /// this allocator (the consumer's snapshot version gate is the
    /// compatibility boundary), never from clients.
    pub fn restore(&self, entries: Vec<Allocation>) -> Vec<Allocation> {
        self.restore_at(entries, Instant::now())
    }

    /// [`Self::restore`] with an injectable `now` (tests).
    pub fn restore_at(&self, entries: Vec<Allocation>, now: Instant) -> Vec<Allocation> {
        let mut g = self.inner.lock();
        let mut kept = Vec::new();
        for entry in entries {
            let key = (entry.external_port, entry.proto);
            // Skip expired entries, an already-taken slot (first-wins),
            // and a port whose owner is another client: port ownership
            // is client-level, so a pre-restore third-party grant wins
            // the whole port, both protos of a saved pair included.
            if entry.expires_at <= now
                || g.active.contains_key(&key)
                || port_owner(&g, entry.external_port)
                    .is_some_and(|owner| owner != entry.internal_ip)
            {
                continue;
            }
            g.last_user_per_port
                .insert(entry.external_port, (entry.internal_ip, now));
            g.held_since.entry(entry.external_port).or_insert(now);
            g.insert_active(entry.clone());
            kept.push(entry);
        }
        kept
    }

    /// Removes every mapping expired at `now` and returns them, so a caller
    /// that tears down backend rules on a timer does not wait for the next
    /// request to sweep them lazily. Arms the same anti-inheritance cooldown
    /// as the lazy sweep, and the release observer hears them alike.
    pub fn sweep_expired(&self) -> Vec<Allocation> {
        self.sweep_expired_at(Instant::now())
    }

    /// [`Self::sweep_expired`] with an injectable `now`.
    pub fn sweep_expired_at(&self, now: Instant) -> Vec<Allocation> {
        let mut evicted = Vec::new();
        self.inner
            .lock()
            .sweep_expired(now, self.cooldown, &mut evicted);
        self.report_released(&evicted);
        evicted
    }

    /// Pure read of every currently active mapping. Consumed by the
    /// Exit -> API sync push that mirrors allocations into the admin
    /// view. Does NOT lazy-sweep expired entries; that happens on the
    /// next `allocate_at`. Callers that need a fresh-only view must
    /// either drive a periodic allocate or filter on `expires_at`.
    #[must_use]
    pub fn snapshot_active(&self) -> Vec<Allocation> {
        self.inner.lock().active.values().cloned().collect()
    }

    /// True while a mapping still routes to `client_ip`, including one past
    /// its lease: its backend rule stays installed until a sweep or a take
    /// removes it here and hands it to the caller for teardown.
    #[must_use]
    pub fn names_address(&self, client_ip: Ipv4Addr) -> bool {
        self.inner
            .lock()
            .active
            .values()
            .any(|alloc| alloc.internal_ip == client_ip)
    }

    /// Remove every active mapping owned by `client_ip` and return
    /// them so the caller can tear down the matching backend rules
    /// (typically nftables DNAT). Each freed port enters the same
    /// cooldown as a regular release: an evicted client cannot
    /// race-recover its port by reconnecting.
    ///
    /// Called by the exit binary's revocation handler whenever the
    /// allowlist drops a pubkey: the tunnel IP becomes unreachable
    /// the moment the QUIC session closes, but without this step
    /// the NAT-PMP allocator would keep the port pinned to the
    /// gone IP and the API admin mirror would stay stale.
    pub fn take_active_for_ip(&self, client_ip: Ipv4Addr) -> Vec<Allocation> {
        self.take_active_for_ip_at(client_ip, Instant::now())
    }

    /// Remove every active mapping at `external_port` (both protos of a
    /// dual-proto pair) and return them so the caller can tear down the
    /// matching backend rules. Used by the admin revoke path: the
    /// control plane pushes the pending port list back to the exit
    /// through the sync response, and the exit drains each entry
    /// through this method before feeding the cleanup worker. Revoking
    /// a port means the whole port number, so both legs go at once.
    ///
    /// Returns an empty vec if no allocation currently holds that port
    /// (already expired, never allocated, or freed by a concurrent
    /// path). The cooldown bookkeeping mirrors the regular release
    /// path so an admin revoke does not let the same port come
    /// back to the same client immediately.
    ///
    /// # Warning
    ///
    /// Removes whatever holds `port` with NO `internal_ip` owner check (it is
    /// the admin-revoke-by-port primitive). NEVER expose it on a
    /// client-reachable path with a client-supplied port, or one client could
    /// evict another's mapping. Client releases go through `release_by_client`.
    pub fn take_active_for_port(&self, port: u16) -> Vec<Allocation> {
        self.take_active_for_port_at(port, Instant::now())
    }

    /// Variant of [`Self::take_active_for_port`] with an injectable
    /// `now` for tests.
    pub fn take_active_for_port_at(&self, port: u16, now: Instant) -> Vec<Allocation> {
        let removed = take_port(&mut self.inner.lock(), port, now + self.cooldown);
        if !removed.is_empty() {
            let n = removed.len() as u64;
            self.counters.releases.fetch_add(n, Ordering::Relaxed);
            self.counters.evictions.fetch_add(n, Ordering::Relaxed);
        }
        removed
    }

    /// Close `port` after an abuse report: remove both legs of whatever holds
    /// it, return them for teardown, and keep the port out of every client's
    /// reach for `quarantine`.
    ///
    /// Differs from [`Self::take_active_for_port`] in what follows the take.
    /// The ordinary cooldown is lifted for the tenant that held the port, so a
    /// payer that reconnects keeps its pinned forward; a pinned client would
    /// therefore get a reported port back at its next renewal. The quarantine
    /// has no such bypass: while it runs, a suggestion of the port reads as
    /// "no preference" (the client is served another port) and the random pick
    /// never lands on it.
    ///
    /// The quarantine is armed even when nothing holds the port, since a report
    /// can arrive after the mapping lapsed and the tenant that let it lapse
    /// must not walk back onto it. A second report never shortens a running
    /// quarantine. `quarantine` is capped at [`MAX_ABUSE_QUARANTINE`].
    ///
    /// The removed mappings are returned rather than reported to the
    /// [`ReleaseObserver`], so the caller can read what it bound to them first,
    /// each with the instant its tenant's holding of the port began
    /// ([`RevokedAllocation::held_since`]), which is what lets the caller tell
    /// whether that tenant held the port at the time a report names.
    ///
    /// # Warning
    ///
    /// Like [`Self::take_active_for_port`], no owner check: never reachable
    /// with a client-supplied port.
    pub fn revoke_for_abuse(&self, port: u16, quarantine: Duration) -> Vec<RevokedAllocation> {
        self.revoke_for_abuse_at(port, quarantine, Instant::now())
    }

    /// [`Self::revoke_for_abuse`] with an injectable `now`.
    pub fn revoke_for_abuse_at(
        &self,
        port: u16,
        quarantine: Duration,
        now: Instant,
    ) -> Vec<RevokedAllocation> {
        let until = now + quarantine.min(MAX_ABUSE_QUARANTINE);
        let mut g = self.inner.lock();
        arm_quarantine(&mut g, port, until);
        let removed = take_port(&mut g, port, now + self.cooldown);
        // Every live port has an entry; `now` only answers for one that would
        // not, and it is the answer that blames nobody for anything earlier.
        let held_since = g.held_since.remove(&port).unwrap_or(now);
        drop(g);
        if !removed.is_empty() {
            let n = removed.len() as u64;
            self.counters.releases.fetch_add(n, Ordering::Relaxed);
            self.counters.evictions.fetch_add(n, Ordering::Relaxed);
            self.counters
                .abuse_revocations
                .fetch_add(1, Ordering::Relaxed);
        }
        removed
            .into_iter()
            .map(|allocation| RevokedAllocation {
                allocation,
                held_since,
            })
            .collect()
    }

    /// Keeps `port` out of every client's reach for `quarantine`, the way
    /// [`Self::revoke_for_abuse`] does, without taking anything: for a
    /// quarantine already decided and still running that this process does
    /// not hold, such as one armed before a restart. Never shortens a running
    /// quarantine; capped at [`MAX_ABUSE_QUARANTINE`].
    pub fn quarantine(&self, port: u16, quarantine: Duration) {
        self.quarantine_at(port, quarantine, Instant::now());
    }

    /// [`Self::quarantine`] with an injectable `now`.
    pub fn quarantine_at(&self, port: u16, quarantine: Duration, now: Instant) {
        let until = now + quarantine.min(MAX_ABUSE_QUARANTINE);
        let mut g = self.inner.lock();
        arm_quarantine(&mut g, port, until);
    }

    /// Number of ports under an abuse quarantine, expired ones included until
    /// the next allocation trims them (useful for metrics and memory-purge
    /// invariant tests).
    #[must_use]
    pub fn abuse_quarantine_count(&self) -> usize {
        self.inner.lock().abuse_quarantine_until.len()
    }

    /// Remove exactly one `(external_port, proto)` slot WITHOUT arming a
    /// cooldown or the anti-rotation entry. For the restore-failure path
    /// only: the backend could not install the rule, so nothing routes
    /// to the slot and the owner's fresh re-request must be able to
    /// grab it back at once. Never expose it on a client-reachable path.
    pub fn take_active_for_slot(&self, port: u16, proto: Proto) -> Option<Allocation> {
        self.inner.lock().active.remove(&(port, proto))
    }

    /// Variant of [`Self::take_active_for_ip`] with an injectable
    /// `now`; used by tests that need to observe the cooldown
    /// bookkeeping deterministically.
    pub fn take_active_for_ip_at(&self, client_ip: Ipv4Addr, now: Instant) -> Vec<Allocation> {
        let mut g = self.inner.lock();
        let keys: Vec<(u16, Proto)> = g
            .active
            .iter()
            .filter_map(|(key, alloc)| (alloc.internal_ip == client_ip).then_some(*key))
            .collect();
        let mut removed = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(alloc) = g.active.remove(&key) {
                g.cooldown_until.insert(key.0, now + self.cooldown);
                g.last_user_per_port
                    .insert(key.0, (alloc.internal_ip, now + self.cooldown));
                removed.push(alloc);
            }
        }
        if !removed.is_empty() {
            let n = removed.len() as u64;
            self.counters.releases.fetch_add(n, Ordering::Relaxed);
            self.counters.evictions.fetch_add(n, Ordering::Relaxed);
        }
        removed
    }

    /// Number of ports currently in cooldown (useful for metrics and
    /// memory-purge invariant tests).
    #[must_use]
    pub fn cooldown_count(&self) -> usize {
        self.inner.lock().cooldown_until.len()
    }

    /// Number of `(port → last_user)` entries in the anti-rotation
    /// map (useful for metrics and memory-purge invariant tests).
    #[must_use]
    pub fn last_user_count(&self) -> usize {
        self.inner.lock().last_user_per_port.len()
    }

    /// Number of clients currently tracked in the rate-limit window
    /// (useful for metrics and memory-purge invariant tests).
    #[must_use]
    pub fn rate_limit_clients_tracked(&self) -> usize {
        self.inner.lock().rate_limit_log.len()
    }

    /// The live mapping of `(client_ip, internal_port, proto)`, if any, read
    /// under the lock without copying the table.
    #[must_use]
    pub fn current_for(
        &self,
        client_ip: Ipv4Addr,
        internal_port: u16,
        proto: Proto,
    ) -> Option<Allocation> {
        self.inner
            .lock()
            .active
            .values()
            .find(|a| {
                (a.internal_ip, a.internal_port, a.proto) == (client_ip, internal_port, proto)
            })
            .cloned()
    }

    /// Whether `client_ip` may make one more change at `now`: a renewal that
    /// moves its mapping to another public port, or that gives or withdraws
    /// the source-rewrite consent. A change costs the backend a transaction
    /// and kernel-flow deletions, so it spends the same per-source budget as
    /// a new port; an unchanged renewal stays free. Reads the budget without
    /// spending it ([`Self::record_change_at`] does, once the change applied).
    ///
    /// # Errors
    ///
    /// [`NatPmpError::RateLimited`] when the window is full.
    pub fn change_allowed_at(&self, client_ip: Ipv4Addr, now: Instant) -> Result<(), NatPmpError> {
        let mut g = self.inner.lock();
        if within_rate_budget(
            &mut g,
            client_ip,
            now,
            self.rate_limit_window,
            self.rate_limit_max,
        ) {
            return Ok(());
        }
        self.counters.rate_limited.fetch_add(1, Ordering::Relaxed);
        let retry_after_secs = g
            .rate_limit_log
            .get(&client_ip)
            .and_then(|log| log.front())
            .map(|t| window_reset_secs(self.rate_limit_window, now.duration_since(*t)))
            .unwrap_or(0);
        Err(NatPmpError::RateLimited {
            client: client_ip,
            retry_after_secs,
        })
    }

    /// Spends one unit of `client_ip`'s per-source budget for a change that
    /// applied (see [`Self::change_allowed_at`]).
    pub fn record_change_at(&self, client_ip: Ipv4Addr, now: Instant) {
        self.inner
            .lock()
            .rate_limit_log
            .entry(client_ip)
            .or_default()
            .push_back(now);
    }

    /// Current per-source rate-limit budget for `client_ip`, without
    /// consuming a slot. Attached by the server to every Map response so
    /// the client/UI can warn before a ban and show a retry countdown
    /// after one.
    #[must_use]
    pub fn rate_limit_status(&self, client_ip: Ipv4Addr) -> RateLimitInfo {
        self.rate_limit_status_at(client_ip, Instant::now())
    }

    /// Variant of [`Self::rate_limit_status`] with an injectable `now`
    /// for tests. Trims the client's sliding window (so the reported
    /// budget reflects the current instant) but never inserts an empty
    /// entry for an unknown client - keeping the read leak-free.
    #[must_use]
    pub fn rate_limit_status_at(&self, client_ip: Ipv4Addr, now: Instant) -> RateLimitInfo {
        let window = self.rate_limit_window;
        let mut g = self.inner.lock();
        let (used, oldest) = match g.rate_limit_log.get_mut(&client_ip) {
            Some(log) => {
                while log.front().is_some_and(|t| now.duration_since(*t) > window) {
                    log.pop_front();
                }
                (log.len(), log.front().copied())
            }
            None => (0, None),
        };
        let attempts_remaining =
            u8::try_from(self.rate_limit_max.saturating_sub(used)).unwrap_or(u8::MAX);
        let window_reset_secs =
            oldest.map_or(0, |t| window_reset_secs(window, now.duration_since(t)));
        RateLimitInfo {
            attempts_remaining,
            window_reset_secs,
        }
    }
}

/// Seconds until a sliding-window entry that is `elapsed_since_oldest`
/// old falls out of `window`. Rounds up to whole seconds (so a partial
/// second still reads as "wait 1s" rather than "0s, retry now" which
/// would just bounce off the limit again). Saturates at `u16::MAX`.
fn window_reset_secs(window: Duration, elapsed_since_oldest: Duration) -> u16 {
    let remaining = window.saturating_sub(elapsed_since_oldest);
    let secs = remaining.as_secs() + u64::from(remaining.subsec_nanos() > 0);
    u16::try_from(secs).unwrap_or(u16::MAX)
}

impl Default for Allocator {
    fn default() -> Self {
        Self::new()
    }
}

/// Longest abuse quarantine [`Allocator::revoke_for_abuse`] arms. A bound
/// only so a caller's `Duration::MAX` cannot overflow the clock; a real
/// quarantine is hours.
pub const MAX_ABUSE_QUARANTINE: Duration = Duration::from_secs(365 * 24 * 3600);

/// Keeps `port` quarantined until `until` at least: a running quarantine is
/// never shortened.
fn arm_quarantine(g: &mut Inner, port: u16, until: Instant) {
    let slot = g.abuse_quarantine_until.entry(port).or_insert(until);
    if until > *slot {
        *slot = until;
    }
}

/// Removes both legs of `port`, arming the ordinary release cooldown until
/// `cooldown_until` for each one taken.
fn take_port(g: &mut Inner, port: u16, cooldown_until: Instant) -> Vec<Allocation> {
    let mut removed = Vec::new();
    for proto in [Proto::Tcp, Proto::Udp] {
        if let Some(alloc) = g.active.remove(&(port, proto)) {
            g.cooldown_until.insert(port, cooldown_until);
            g.last_user_per_port
                .insert(port, (alloc.internal_ip, cooldown_until));
            removed.push(alloc);
        }
    }
    removed
}

/// Whether `client_ip` still has a slot in its sliding rate-limit window,
/// trimming the window on the way. Reads the budget WITHOUT consuming it: the
/// caller uses it to decide whether a refusal may pay for a deployer callback,
/// and the one place that charges a slot does so on its own.
fn within_rate_budget(
    g: &mut Inner,
    client_ip: Ipv4Addr,
    now: Instant,
    window: Duration,
    max: usize,
) -> bool {
    let log = g.rate_limit_log.entry(client_ip).or_default();
    while log.front().is_some_and(|t| now.duration_since(*t) > window) {
        log.pop_front();
    }
    log.len() < max
}

/// Clamps `requested_secs` to `[NATPMP_LIFETIME_MIN_SECS,
/// NATPMP_LIFETIME_MAX_SECS]`. Returns a `Duration` >= min.
///
/// RFC §3.3 note: if the client asks for 0, it's a delete - the
/// caller must have intercepted that earlier. Clamp to min as a
/// safety net so we never create a 0s mapping.
fn clamp_lifetime(requested_secs: u32) -> Duration {
    let s = requested_secs.clamp(NATPMP_LIFETIME_MIN_SECS, NATPMP_LIFETIME_MAX_SECS);
    Duration::from_secs(u64::from(s))
}

/// Whether external port `p` falls within the allocator's range.
fn port_in_range(p: u16, range: (u16, u16)) -> bool {
    p >= range.0 && p <= range.1
}

/// The client holding external port `p` through either proto slot, if
/// any. Callers run after the lazy expiry sweep, so a returned owner is
/// live. Port ownership is client-level: the allocation paths guarantee
/// both slots of one port always belong to the same `internal_ip`.
fn port_owner(g: &Inner, p: u16) -> Option<Ipv4Addr> {
    g.active
        .get(&(p, Proto::Tcp))
        .or_else(|| g.active.get(&(p, Proto::Udp)))
        .map(|a| a.internal_ip)
}

/// Whether external port `p` may be granted to `client_ip`.
///
/// A port is eligible when NEITHER proto slot is actively mapped and it
/// is not within the post-release cooldown. The cooldown exists to stop
/// a *different* client from inheriting a port whose previous tenant may
/// still receive residual inbound traffic. (Granting the free proto slot
/// of a port the SAME client already owns is handled by the callers via
/// [`port_owner`], not here.)
///
/// "Different client" is read at the TENANT level, not the address level: a
/// payer that reconnects onto a new inner address, or that runs a second
/// device, bypasses the cooldown on a port one of its own addresses just
/// released. The pinned-port UX is worth it (the alternative is a forward
/// that stays dead for five minutes after every reconnect), and the traffic
/// that can cross is residual inbound aimed at a port the same subscription
/// gave up seconds earlier. A different tenant is still blocked, which is the
/// case the cooldown was written for.
///
/// `reclaim` distinguishes the two call paths:
/// - `None` (no-preference random pick / refresh reuse): the port's own
///   previous owner is ALSO steered away from its just-released port -
///   anti-predictable-rotation when the client expressed no preference.
/// - `Some(tenant)` (EXPLICIT suggestion): the previous owner may reclaim its
///   OWN port immediately, bypassing only its own cooldown (a different
///   tenant is still blocked). Routing an explicit suggestion through
///   the `None` path was the bug behind "I pin port X but get a random
///   port until the next renewal". `tenant` holds every address of the
///   requester, so a client that reconnected onto a new address is not read
///   as the "different client" the cooldown exists to block.
fn port_eligible(
    g: &Inner,
    p: u16,
    client_ip: Ipv4Addr,
    now: Instant,
    reclaim: Option<&HashSet<Ipv4Addr>>,
) -> bool {
    if g.active.contains_key(&(p, Proto::Tcp)) || g.active.contains_key(&(p, Proto::Udp)) {
        return false;
    }
    // An abuse quarantine comes before the tenant bypass below, which is the
    // whole difference between it and the cooldown.
    if g.abuse_quarantine_until
        .get(&p)
        .is_some_and(|until| *until > now)
    {
        return false;
    }
    // The tenant reclaiming a port it just released (explicit suggestion
    // only): bypass its own cooldown.
    if let Some(tenant) = reclaim
        && g.last_user_per_port
            .get(&p)
            .is_some_and(|(prev_ip, expiry)| tenant.contains(prev_ip) && *expiry > now)
    {
        return true;
    }
    g.cooldown_until.get(&p).is_none_or(|t| *t <= now)
        && g.last_user_per_port
            .get(&p)
            .is_none_or(|(prev_ip, expiry)| *prev_ip != client_ip || *expiry <= now)
}

/// Maximum random attempts before falling back to the linear path of
/// `pick_port`. On a lightly loaded pool (<99%), 256 uniform draws
/// statistically cover almost all cases with
/// `(1 - p_free) ** 256 ≈ 0` for p_free >= 1%. On a near-full pool the
/// linear fallback (O(range_size)) takes over, but that case is
/// already in the exhaustion regime where we return `Exhausted`.
const PICK_PORT_RANDOM_TRIES: usize = 256;

/// Picks a free port in `range`:
/// 1. if `reuse != 0` (the port the client's refresh just reclaimed) and
///    its `proto` slot is grantable to this client, return it - port
///    stability across renewals, including the dual-proto case where the
///    client still owns the port through the other proto's live leg.
/// 2. otherwise, draw randomly up to [`PICK_PORT_RANDOM_TRIES`]
///    indices from the range. Hot case: lightly loaded pool → finds
///    one in O(1).
/// 3. linear fallback in `O(range_size)` only when the pool is nearly
///    full (< 1% free) - acceptable since we are at the edge of
///    `Exhausted`.
/// 4. otherwise `None` (= [`NatPmpError::Exhausted`]).
///
/// Earlier versions collected the whole range into a `Vec<u16>`
/// (32 KB for 16384 ports) and Fisher-Yates shuffled the entire vec
/// on *every* NAT-PMP allocation, holding the global allocator lock.
/// This was a measured bottleneck under sustained load.
fn pick_port(
    g: &Inner,
    range: (u16, u16),
    proto: Proto,
    reuse: u16,
    client_ip: Ipv4Addr,
    now: Instant,
) -> Option<u16> {
    // No reclaim group: this is the no-preference path (random pick /
    // refresh reuse), where anti-rotation steers a client away from its own
    // recently-released port. Explicit suggestions are handled by the strict
    // pre-check, not here. A port the client still
    // owns through the other proto's live leg bypasses `port_eligible`
    // (which requires a fully free port): the renewing leg must not hop
    // ports just because its sibling is mapped.
    if reuse != 0 && port_in_range(reuse, range) && !g.active.contains_key(&(reuse, proto)) {
        let owned_by_client = port_owner(g, reuse).is_some_and(|owner| owner == client_ip);
        if owned_by_client || port_eligible(g, reuse, client_ip, now, None) {
            return Some(reuse);
        }
    }

    let range_size = u32::from(range.1 - range.0) + 1;
    let mut rng = rand::rng();

    // Hot path: uniform draw without alloc. Covers the overwhelming
    // majority of real cases where the pool is not saturated.
    let tries = (range_size as usize).min(PICK_PORT_RANDOM_TRIES);
    for _ in 0..tries {
        let offset = rng.random_range(0..range_size);
        // Cast safe: range_size <= 65536, offset < range_size, so
        // range.0 + offset <= u16::MAX (the addition fits in u32 and
        // the result fits in u16 since it is <= range.1).
        let p = range.0 + u16::try_from(offset).expect("offset < range_size <= 65536");
        if port_eligible(g, p, client_ip, now, None) {
            return Some(p);
        }
    }

    // Linear fallback. Only reached when the pool is full enough that
    // 256 uniform draws hit no free port.
    (range.0..=range.1).find(|&p| port_eligible(g, p, client_ip, now, None))
}
