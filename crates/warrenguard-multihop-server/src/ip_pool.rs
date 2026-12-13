//! IPv4 pool allocator for multi-hop client IP negotiation.
//!
//! Each multi-hop connection accepted by the exit gets a unique IPv4
//! from a configurable subnet (default `10.66.0.0/24`), so multiple
//! clients can share one exit-side TUN without colliding on the
//! gateway. See `.planning/session-aa-multi-hop-ip-nego-design.md`
//! for the end-to-end protocol context.
//!
//! Allocation lifecycle :
//!
//! 1. A fresh QUIC connection arrives.
//! 2. The exit pump assigns a `ConnId` (any caller-chosen u64 unique to
//!    the connection - Quinn's `ConnectionId` mapped to u64 works) and
//!    calls [`IpAllocator::allocate`].
//! 3. The returned `Ipv4Addr` is sealed as an `IpAssign` control
//!    message and sent back to the client.
//! 4. On connection close, [`IpAllocator::release`] returns the address
//!    to the free set. Allocation draws a RANDOM free host (not arrival
//!    order) so the inner IP is never a positional function of a stable
//!    client identifier (Mullvad cross-exit egress-fingerprint lesson).
//!
//! An exit restart loses every allocation, since none is ever written to
//! disk, and the pool hands a redialling client a new address whatever it
//! names: the previous process's flows end at the restart either way, and a
//! named address is no proof of having held it.
//!
//! An address something outside the pool still routes traffic to, such as a
//! departed client's port forward, stays out of the draw until that route
//! ends; only the key that last held it gets it back ([`AddressClaims`]).
//!
//! The allocator is **not** thread-safe. Wrap in `Arc<Mutex<_>>` for
//! shared access across the multi-conn spawn loop.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::watch;

/// Minimal SplitMix64 PRNG used ONLY to pick which free host a fresh
/// session lands on. It is not cryptographic: the value it protects is a
/// tunnel-internal position that is masqueraded away before egress (never
/// visible to a destination), so the requirement is "no stable-identifier
/// -derived ordering", not unpredictability. Seeded from OS entropy at
/// construction (`os_seed`), so two exits draw independently and no
/// position is a function of arrival order or of any client identifier.
/// A deterministic seed constructor exists for tests only.
#[derive(Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-ish index in `0..n`. Caller guarantees `n > 0`.
    fn bounded(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }
}

/// Draw a seed from the OS RNG. Falls back to a coarse time-based seed if
/// the OS entropy source is unavailable, which must never panic here: a
/// weaker seed only degrades position spreading, it does not break
/// correctness or leak an identifier.
fn os_seed() -> u64 {
    use rand_core::{OsRng, TryRngCore};
    let mut rng = OsRng;
    rng.try_next_u64().unwrap_or_else(|_| {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x1234_5678_9ABC_DEF0)
            ^ 0x9E37_79B9_7F4A_7C15
    })
}

/// Tells the pool which addresses something outside it still routes traffic
/// to after the session holding them ended.
///
/// The pool returns an address to its free set the moment its last
/// connection closes. A deployer that forwards inbound traffic to a tunnel
/// address (a NAT-PMP port mapping) keeps that route for a grace period after
/// the session ends, so that the client can come back and keep its port. A
/// new session drawn onto such an address would receive the departed client's
/// forwarded traffic, and could refresh or delete its mappings as if it were
/// that client.
///
/// So the pool hands a claimed address back only to the key that last held
/// it, through that key's sticky binding: that is the departed client
/// reconnecting, and the forwards are its own. A client whose key changes
/// with every session cannot be told from a stranger, so it is drawn another
/// address and asks for its forwards again. A claimed address stays out of
/// the draw until its claim ends, so every claim must end on its own once no
/// session holds the address (the deployer's orphan reaper releasing its
/// mappings).
///
/// Asked with the pool's lock held, whenever the pool is about to hand out a
/// free address: answer cheaply from your own state and never call back into
/// the pool.
pub trait AddressClaims: Send + Sync {
    /// True while something outside the pool still routes traffic to `addr`.
    fn is_claimed(&self, addr: Ipv4Addr) -> bool;
}

/// What [`AddressRenewal::renew`] returns.
pub type RenewalFuture = std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send>>;

/// A deployer's way to end, at once, every flow a released address still
/// carries, so the address can go to another key without its rest and its
/// cleaning: a generation per address in the conntrack mark
/// (`warrenguard_natpmp_server::generations`). See
/// [`IpAllocator::set_address_renewal`].
pub trait AddressRenewal: Send + Sync {
    /// Ends every flow of `addr`'s earlier holders; true once done. The
    /// future must run to its end even when its caller is dropped.
    fn renew(&self, addr: Ipv4Addr) -> RenewalFuture;
}

/// A setup's part in the renewal of an address it holds
/// ([`IpAllocator::renewal_step`]).
pub enum RenewalStep {
    /// Run the renewal, report it through [`IpAllocator::renewal_done`],
    /// then answer the setups waiting on it.
    Run(Arc<dyn AddressRenewal>, watch::Sender<Option<bool>>),
    /// Another setup runs it: route once it answered.
    Wait(watch::Receiver<Option<bool>>),
}

impl std::fmt::Debug for RenewalStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Run(..) => "RenewalStep::Run",
            Self::Wait(_) => "RenewalStep::Wait",
        })
    }
}

/// Pays the renewal `addr` owes, or waits for the setup paying it. False
/// when the renewal failed (counted in [`IpAllocator::young_draws`]): the
/// address may still carry its earlier holders' flows, so the setup is
/// refused and the renewal stays owed. Call it after an allocation and
/// before the address's downlink route exists, from every setup that holds
/// it.
#[must_use = "an address whose renewal failed must not be routed"]
pub async fn renew_before_routing(pool: &Mutex<IpAllocator>, addr: Ipv4Addr) -> bool {
    loop {
        let step = pool.lock().renewal_step(addr);
        match step {
            None => return true,
            Some(RenewalStep::Run(renewal, done)) => {
                let ok = renewal.renew(addr).await;
                pool.lock().renewal_done(addr, ok);
                let _ = done.send(Some(ok));
                return ok;
            }
            Some(RenewalStep::Wait(mut answer)) => {
                if let Ok(ok) = answer.wait_for(Option::is_some).await {
                    return *ok == Some(true);
                }
            }
        }
    }
}

/// The deployer's [`AddressRenewal`], wrapped so the pool keeps its `Debug`.
#[derive(Clone)]
struct Renewal(Arc<dyn AddressRenewal>);

impl std::fmt::Debug for Renewal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AddressRenewal")
    }
}

/// The deployer's [`AddressClaims`], wrapped so the pool keeps its `Debug`.
struct Claims(Arc<dyn AddressClaims>);

impl std::fmt::Debug for Claims {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AddressClaims")
    }
}

/// Caller-supplied unique identifier for a multi-hop connection. The
/// allocator keys its `used` map on this so multiple `allocate` calls
/// for the same connection are idempotent (return the same IP).
pub type ConnId = u64;

/// Session-placement intent a client declares through the (pre-existing)
/// `prefer_ipv4` field of its `IpRequest`/`IpRequestV7`. The downlink route
/// table keys ownership on the assigned inner IP, so two LIVE sessions of
/// one wallet sharing an IP steal each other's return packets whenever
/// their inner flows collide (identical 5-tuples collapse in the kernel
/// NAT, ICMP fans out round-robin). The intent lets the allocator place
/// each SESSION on its own IP while bonded connections of one session
/// still share theirs.
///
/// Hint-capable clients send `0.0.0.0` on a session's first connection and
/// the session's assigned IP on every later one (bonded secondaries,
/// overlap or fast reconnects). Deployed hint-less clients decode to
/// [`Self::Legacy`] and keep the historical semantics untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionIntent {
    /// No hint on the wire: historical same-pubkey sharing (deployed
    /// clients, bonded or not). Behavior byte-for-byte unchanged.
    Legacy,
    /// `prefer_ipv4 = 0.0.0.0`: an independent session start. Never
    /// co-housed on an IP a live session of the same key holds; still
    /// granted the sticky IP when that IP is free.
    Fresh,
    /// `prefer_ipv4 = <addr>`: this connection belongs to the session
    /// holding `<addr>`. Shared only when `<addr>` is held by (or sticky
    /// for) the SAME authenticated key, so a hint can never land a client
    /// on another identity's address.
    Join(Ipv4Addr),
}

impl SessionIntent {
    /// Derives the intent from the raw wire hint. `0.0.0.0` is the
    /// "session-fresh" sentinel: it is never an allocatable host, so no
    /// legal join target is shadowed.
    #[must_use]
    pub fn from_prefer_ipv4(hint: Option<[u8; 4]>) -> Self {
        match hint {
            None => Self::Legacy,
            Some([0, 0, 0, 0]) => Self::Fresh,
            Some(addr) => Self::Join(Ipv4Addr::from(addr)),
        }
    }
}

/// [`SessionIntent`] projected for the IPv6 allocator. The wire carries no
/// v6 hint; the caller derives this from the v4 placement decision:
/// `Join` names the sibling connections that share the session's v4, so
/// the v6 allocation joins the same session's interface ID.
#[derive(Debug, Clone, Copy)]
pub enum SessionIntentV6<'a> {
    /// Hint-less request: historical same-pubkey sharing.
    Legacy,
    /// Independent session start: never co-housed on a live-held offset.
    Fresh,
    /// Share the interface ID held by these same-key sibling connections.
    Join(&'a [ConnId]),
}

/// The live allocations of a pool: the address each connection holds, the
/// key that authenticated it, and the connections holding each address.
///
/// Bonded connections of one session share an address, so "who holds this
/// address", "does this key hold it" and "is it free again" are asked on
/// every allocation and release. `by_addr` answers them in time proportional
/// to that address's own holders, never to every connection on the exit.
#[derive(Debug)]
struct Holdings<A> {
    by_conn: HashMap<ConnId, A>,
    owners: HashMap<ConnId, [u8; 32]>,
    by_addr: HashMap<A, Vec<ConnId>>,
}

impl<A: Copy + Eq + std::hash::Hash> Holdings<A> {
    fn new() -> Self {
        Self {
            by_conn: HashMap::new(),
            owners: HashMap::new(),
            by_addr: HashMap::new(),
        }
    }

    fn address_of(&self, conn: ConnId) -> Option<A> {
        self.by_conn.get(&conn).copied()
    }

    fn owner_of(&self, conn: ConnId) -> Option<&[u8; 32]> {
        self.owners.get(&conn)
    }

    /// Records that `conn` holds `addr`, authenticated by `owner` when there
    /// is one. `conn` holds nothing yet: every allocation path answers a
    /// known connection with the address it already holds before it gets
    /// here.
    fn hold(&mut self, conn: ConnId, addr: A, owner: Option<[u8; 32]>) {
        debug_assert!(
            !self.by_conn.contains_key(&conn),
            "a connection holds one address"
        );
        self.by_conn.insert(conn, addr);
        self.by_addr.entry(addr).or_default().push(conn);
        if let Some(owner) = owner {
            self.owners.insert(conn, owner);
        }
    }

    /// Forgets `conn`. Returns the address it held, and whether no connection
    /// holds that address any more.
    fn release(&mut self, conn: ConnId) -> Option<(A, bool)> {
        self.owners.remove(&conn);
        let addr = self.by_conn.remove(&conn)?;
        let vacated = self.by_addr.get_mut(&addr).is_none_or(|holders| {
            holders.retain(|&c| c != conn);
            holders.is_empty()
        });
        if vacated {
            self.by_addr.remove(&addr);
        }
        Some((addr, vacated))
    }

    fn holders(&self, addr: A) -> &[ConnId] {
        self.by_addr.get(&addr).map_or(&[], Vec::as_slice)
    }

    fn is_held(&self, addr: A) -> bool {
        self.by_addr.contains_key(&addr)
    }

    /// True when `addr` is held by at least one connection `pubkey`
    /// authenticated.
    fn held_by(&self, addr: A, pubkey: &[u8; 32]) -> bool {
        self.holders(addr)
            .iter()
            .any(|c| self.owners.get(c) == Some(pubkey))
    }

    fn len(&self) -> usize {
        self.by_conn.len()
    }

    /// Re-attributes every connection `from` authenticated to `to`.
    fn transfer_owner(&mut self, from: &[u8; 32], to: [u8; 32]) {
        for owner in self.owners.values_mut().filter(|owner| *owner == from) {
            *owner = to;
        }
    }
}

/// Errors returned by [`IpAllocator::new`].
#[derive(Debug, thiserror::Error)]
pub enum IpPoolError {
    /// Prefix length is outside the IPv4 range (1..=32).
    #[error("invalid IPv4 prefix length {prefix_len} (expected 1..=32)")]
    InvalidPrefix {
        /// Prefix length passed by the caller.
        prefix_len: u8,
    },
    /// Subnet has no usable host beyond the gateway (e.g. `/31` or `/32`).
    #[error(
        "subnet {network}/{prefix_len} has no usable host beyond gateway {gateway} (subnet capacity {capacity})"
    )]
    NoUsableHosts {
        /// Subnet network address derived from `network_ipv4 & netmask`.
        network: Ipv4Addr,
        /// Prefix length passed by the caller.
        prefix_len: u8,
        /// Gateway address passed by the caller.
        gateway: Ipv4Addr,
        /// Host count in the subnet excluding network + broadcast.
        capacity: u32,
    },
    /// Gateway does not belong to the supplied subnet.
    #[error("gateway {gateway} is not inside subnet {network}/{prefix_len}")]
    GatewayOutsideSubnet {
        /// Subnet network address.
        network: Ipv4Addr,
        /// Subnet prefix length.
        prefix_len: u8,
        /// Gateway address that violated the subnet bound.
        gateway: Ipv4Addr,
    },
}

/// IPv4 pool with allocate / release semantics and RANDOM free-host
/// selection. See the module docs for the wider IP-negotiation flow.
///
/// A fresh, non-sticky allocation draws a uniformly random free host from
/// an OS-seeded PRNG, not the lowest free host in arrival order. The old
/// FIFO ordering made the assigned inner IP a deterministic function of
/// arrival order (a weak positional signal, and one design change away
/// from the Mullvad cross-exit egress fingerprint). Random selection
/// removes it and costs nothing on a small subnet. The inner IP is
/// masqueraded away before egress, so it is never destination-visible;
/// this hardening keeps it from becoming a stable-identifier position.
///
/// The optional `sticky` map records the most recent
/// IP each client pubkey received, so [`IpAllocator::allocate_for_pubkey`]
/// can serve a sticky address across reconnects. Stickiness is
/// best-effort : if the previously-allocated IP has been recycled to
/// another client in the meantime, the keyed allocate falls back to a
/// fresh pop from `free`. The map is in-memory only and resets at
/// process restart, which keeps the privacy property (no on-disk
/// per-client identifier).
///
/// The sticky map is **self-cleaning** : when a
/// fresh allocate (path 3 in [`Self::allocate_for_pubkey`]) recycles
/// an address that was sticky-bound to a *different* pubkey, the stale
/// binding is evicted. This maintains the invariant `sticky.len() ≤
/// pool.capacity()` - each in-use IP has at most one sticky owner - so
/// memory cannot grow beyond the subnet size regardless of how many
/// distinct pubkeys ever connect. A malicious client rotating its
/// Ed25519 signing key on every reconnect therefore cannot inflate the
/// exit's RSS unboundedly (for a /24 the worst case is ≈ 25 KB).
#[derive(Debug)]
pub struct IpAllocator {
    network: Ipv4Addr,
    prefix_len: u8,
    gateway: Ipv4Addr,
    /// Free hosts in no meaningful order: allocation swap-removes a random
    /// index, release pushes back. Order carries no information by design.
    /// Taking a named host back (a sticky or joined address) walks it, a cost
    /// bounded by the subnet the deployer configures, not by client traffic.
    free: Vec<Ipv4Addr>,
    rng: SplitMix64,
    /// Live allocations, with the pubkey that authenticated each (absent for
    /// the legacy no-pubkey `allocate` path). The owner is what the
    /// same-pubkey sharing in [`Self::allocate_for_pubkey`] checks: an
    /// address may only be shared between connections of the SAME identity.
    used: Holdings<Ipv4Addr>,
    sticky: HashMap<[u8; 32], Ipv4Addr>,
    /// `None` until the deployer wires [`Self::set_address_claims`].
    claims: Option<Claims>,
    /// Where each free address sits in `free`, so taking a named one is
    /// O(1).
    free_pos: HashMap<Ipv4Addr, usize>,
    /// When each free address was last released. An address never held
    /// since this process started has no entry: the deployer deleted every
    /// flow of the pool before the pool served
    /// ([`Self::hold_until_start_deletion`]), so nothing routes to it, or
    /// said it could not ([`Self::start_deletion_done`]) and every address got
    /// an entry. Bounded by the subnet.
    released_at: HashMap<Ipv4Addr, Instant>,
    /// The releases in the order they happened (monotone in time): the
    /// front is the address free longest. An entry whose address was taken
    /// since is stale and skipped; the deque is compacted when stale ones
    /// outnumber the live ones.
    released: VecDeque<(Ipv4Addr, Instant)>,
    /// For each key, the free addresses its sessions released last: a key
    /// that needs another address takes one of these first, so it never
    /// touches more addresses than it has had sessions at once. Each free
    /// address is in at most one list, so the total is bounded by the
    /// subnet; an entry leaves when another key takes the address or once it
    /// rested the reuse age (`former_order`), whichever comes first. Held in
    /// memory only.
    former: HashMap<[u8; 32], Vec<Ipv4Addr>>,
    /// Every release in the order it was made, with its instant: once an
    /// address rested the reuse age, its entry in `former` and its last
    /// holder are dropped.
    former_order: VecDeque<(Ipv4Addr, Instant)>,
    /// The free addresses never held since the start, drawn at random
    /// without a walk of the free list. Taken lazily: an address another
    /// path took is dropped when a draw meets it. Only shrinks.
    never_held: Vec<Ipv4Addr>,
    /// See [`Self::set_reuse_age`]; zero draws among every free address.
    reuse_age: Duration,
    /// How long the released address last drawn for a new key had rested.
    last_draw_age: Option<Duration>,
    /// Released addresses handed to a new key before their flows were ended
    /// ([`Self::clean_requests`]) or renewed ([`Self::set_address_renewal`]).
    young_draws: u64,
    /// `None` until the deployer wires [`Self::set_address_renewal`].
    renewal: Option<Renewal>,
    /// Addresses drawn for a new key whose earlier holders' flows still run:
    /// owed until a renewal or a cleaning succeeds ([`Self::renewal_step`]).
    /// Bounded by the subnet.
    renewal_due: HashSet<Ipv4Addr>,
    /// The renewals in flight, each answered to every setup waiting on it.
    renewing: HashMap<Ipv4Addr, watch::Receiver<Option<bool>>>,
    /// Young draws whose renewal succeeded.
    renewed_draws: u64,
    /// The key of the last connection that held each address, `None` for a
    /// keyless one. A claimed address goes back to that key only: whatever
    /// still routes to it was left by that key's sessions. An entry goes
    /// once its address rested the reuse age; bounded by the subnet.
    last_holder: HashMap<Ipv4Addr, Option<[u8; 32]>>,
    /// Free addresses that rested the reuse age and whose flows the deployer
    /// ended since their release: what a new key gets once no never-held
    /// address is left. Bounded by [`CLEAN_RESERVE`]; an entry goes when the
    /// address is held again.
    clean: Vec<Ipv4Addr>,
    /// Free addresses whose flows the deployer is ending: they go to no one
    /// until it reports, unless the pool has nothing else.
    cleaning: HashSet<Ipv4Addr>,
    /// Set until the deployer reports its start-up deletion of the pool's
    /// flows ([`Self::hold_until_start_deletion`]): no address goes out
    /// before.
    awaiting_start: bool,
    /// The v4 prefixes of service addresses the exit answers on besides the
    /// gateway (resolvers bound on the tunnel interface), empty until the
    /// deployer declares one. The destination gate admits them, and the
    /// hosts of one that lies inside the pool are never handed out.
    service_prefixes: Vec<(Ipv4Addr, u8)>,
}

/// How many random probes a draw makes in one list before it moves on.
const DRAW_TRIES: usize = 32;

/// How many rested addresses the pool keeps cleaned ahead of need, cleaned
/// or being cleaned. A clean costs the deployer two walks of the conntrack
/// table (1.25 s each on a full 524 288-entry table, bench 2026-12-02), so
/// the reserve is what absorbs a burst of new keys while the worker catches
/// up, and small enough that the walks it costs are spent only near need.
pub const CLEAN_RESERVE: usize = 64;

/// The never-held addresses left below which the pool starts cleaning its
/// reserve. At 8 new keys a second, the rate above which the rest of a
/// released address falls under the reuse age on a /16 (doc 99), 4096
/// never-held addresses last about 8.5 minutes, in which the worker cleans
/// about 170 addresses at 3 s each on a full table: the reserve is full
/// before the never-held ones run out.
pub const CLEAN_LOW_WATER: usize = 4096;

/// Whether `addr` lies inside `network / prefix_len`.
fn in_prefix_v4(network: Ipv4Addr, prefix_len: u8, addr: Ipv4Addr) -> bool {
    if prefix_len == 0 {
        return true;
    }
    if prefix_len > 32 {
        return false;
    }
    let mask = u32::MAX << (32 - prefix_len);
    (u32::from(addr) & mask) == (u32::from(network) & mask)
}

impl IpAllocator {
    /// Build a pool covering every host of `network_ipv4 / prefix_len`
    /// except `gateway` (which the exit-side TUN already owns).
    ///
    /// The network and broadcast addresses are also excluded.
    ///
    /// # Errors
    ///
    /// See [`IpPoolError`].
    pub fn new(
        network_ipv4: Ipv4Addr,
        prefix_len: u8,
        gateway: Ipv4Addr,
    ) -> Result<Self, IpPoolError> {
        Self::with_seed(network_ipv4, prefix_len, gateway, os_seed())
    }

    /// Build a pool with an explicit PRNG seed. Tests use this to drive the
    /// random free-host selection deterministically; production goes
    /// through [`Self::new`], which seeds from OS entropy.
    ///
    /// # Errors
    ///
    /// See [`IpPoolError`].
    pub fn with_seed(
        network_ipv4: Ipv4Addr,
        prefix_len: u8,
        gateway: Ipv4Addr,
        seed: u64,
    ) -> Result<Self, IpPoolError> {
        if prefix_len == 0 || prefix_len > 32 {
            return Err(IpPoolError::InvalidPrefix { prefix_len });
        }
        let host_bits = 32 - u32::from(prefix_len);
        let netmask: u32 = if host_bits == 32 {
            0
        } else {
            u32::MAX << host_bits
        };
        let network_u32 = u32::from(network_ipv4) & netmask;
        let network = Ipv4Addr::from(network_u32);
        let broadcast_u32 = network_u32 | !netmask;

        // /31 has 2 addresses (RFC 3021 point-to-point) - but with a
        // dedicated gateway we still need at least 1 free host, which
        // requires the subnet to have at least 3 host slots total
        // (network + gateway + 1). /30 is the smallest workable prefix
        // when network + broadcast are reserved.
        let subnet_capacity = if host_bits >= 31 {
            // /1 .. /0 are absurd but allowed by the prefix range; cap
            // saturating to avoid integer overflow on /0.
            u32::MAX
        } else {
            (1u32 << host_bits).saturating_sub(2)
        };
        if (u32::from(gateway) & netmask) != network_u32 {
            return Err(IpPoolError::GatewayOutsideSubnet {
                network,
                prefix_len,
                gateway,
            });
        }
        if subnet_capacity == 0 {
            return Err(IpPoolError::NoUsableHosts {
                network,
                prefix_len,
                gateway,
                capacity: subnet_capacity,
            });
        }
        // Build the free set : iterate every host in the subnet, exclude
        // network + broadcast + gateway. Order is irrelevant because
        // allocation draws a RANDOM index (anti-correlation): the assigned
        // host must not be a function of arrival order.
        let mut free = Vec::new();
        for host in (network_u32 + 1)..broadcast_u32 {
            let addr = Ipv4Addr::from(host);
            if addr == gateway {
                continue;
            }
            free.push(addr);
        }
        if free.is_empty() {
            return Err(IpPoolError::NoUsableHosts {
                network,
                prefix_len,
                gateway,
                capacity: subnet_capacity,
            });
        }
        let free_pos = free.iter().enumerate().map(|(i, &a)| (a, i)).collect();
        let mut pool = Self {
            network,
            prefix_len,
            gateway,
            free,
            rng: SplitMix64::new(seed),
            used: Holdings::new(),
            sticky: HashMap::new(),
            claims: None,
            free_pos: HashMap::new(),
            released_at: HashMap::new(),
            released: VecDeque::new(),
            former: HashMap::new(),
            former_order: VecDeque::new(),
            never_held: Vec::new(),
            reuse_age: Duration::ZERO,
            last_draw_age: None,
            young_draws: 0,
            renewal: None,
            renewal_due: HashSet::new(),
            renewing: HashMap::new(),
            renewed_draws: 0,
            last_holder: HashMap::new(),
            clean: Vec::new(),
            cleaning: HashSet::new(),
            awaiting_start: false,
            service_prefixes: Vec::new(),
        };
        pool.free_pos = free_pos;
        pool.never_held = pool.free.clone();
        Ok(pool)
    }

    /// Keep every address `claims` names from new sessions (see
    /// [`AddressClaims`]). Call it once, on a freshly built pool, before
    /// serving; a later call replaces the earlier claims.
    pub fn set_address_claims(&mut self, claims: Arc<dyn AddressClaims>) {
        self.claims = Some(Claims(claims));
    }

    /// How long a released address stays its last key's before the pool may
    /// clean it for another key ([`Self::clean_requests`]): a key that comes
    /// back within it gets its own address back with its flows intact. A new
    /// key draws a never-held address first, then a rested address whose
    /// flows were ended, and only when neither is left the address released
    /// longest ago, counted ([`Self::young_draws`]). The kernel may still hold
    /// flows of a departed session (a remote that keeps sending to it
    /// refreshes them for as long as it sends), and their packets follow the
    /// address, not the session. A session is never refused while an
    /// address is free. Call it once, on a freshly built pool, before
    /// serving.
    pub fn set_reuse_age(&mut self, age: Duration) {
        self.reuse_age = age;
    }

    /// Hand out no address until [`Self::start_deletion_done`]: the deployer
    /// deletes the previous process's flows of the pool first. Call it once,
    /// on a freshly built pool.
    pub fn hold_until_start_deletion(&mut self) {
        self.awaiting_start = true;
    }

    /// The deployer's start-up deletion of the pool's flows ended: the pool
    /// serves from now on. When it did not delete everything (`cleared`
    /// false), no address counts as clean or never held
    /// ([`Self::assume_start_flows_remain`]).
    pub fn start_deletion_done(&mut self, cleared: bool) {
        if !cleared {
            self.assume_start_flows_remain();
        }
        self.awaiting_start = false;
    }

    /// The addresses whose flows the deployer should end now, each marked as
    /// being cleaned until [`Self::clean_done`] reports it: once fewer than
    /// [`CLEAN_LOW_WATER`] never-held addresses are left, the free addresses
    /// released longest ago that rested the reuse age, unclaimed, up to
    /// [`CLEAN_RESERVE`] cleaned or being cleaned. Never an address within
    /// the reuse age: its key may come back to it and its flows. Also drops
    /// what the pool keeps about addresses that rested ([`Self::prune`]).
    pub fn clean_requests(&mut self, now: Instant) -> Vec<Ipv4Addr> {
        self.prune(now);
        self.never_held
            .retain(|a| self.free_pos.contains_key(a) && !self.released_at.contains_key(a));
        if self.never_held.len() >= CLEAN_LOW_WATER {
            return Vec::new();
        }
        let want = CLEAN_RESERVE.saturating_sub(self.clean.len() + self.cleaning.len());
        let mut out = Vec::new();
        for &(addr, at) in &self.released {
            if out.len() >= want {
                break;
            }
            if now.saturating_duration_since(at) < self.reuse_age {
                break;
            }
            if self.released_at.get(&addr) != Some(&at)
                || self.cleaning.contains(&addr)
                || self.clean.contains(&addr)
                || self.claimed(addr)
            {
                continue;
            }
            out.push(addr);
        }
        self.cleaning.extend(out.iter().copied());
        out
    }

    /// The deployer ended the flows of `addr` (`ok`), or could not. A cleaned
    /// address still free joins the reserve; one that failed waits for the
    /// next [`Self::clean_requests`].
    pub fn clean_done(&mut self, addr: Ipv4Addr, ok: bool) {
        if self.cleaning.remove(&addr)
            && ok
            && self.free_pos.contains_key(&addr)
            && self.released_at.contains_key(&addr)
        {
            self.renewal_due.remove(&addr);
            self.clean.push(addr);
        }
    }

    /// How many addresses are cleaned, and how many being cleaned.
    #[must_use]
    pub fn clean_reserve(&self) -> (usize, usize) {
        (self.clean.len(), self.cleaning.len())
    }

    /// Drops what the pool keeps about the addresses that rested the reuse
    /// age since their release: which key released them, and which key held
    /// them last. A deployer calls it periodically; [`Self::clean_requests`]
    /// does.
    pub fn prune(&mut self, now: Instant) {
        self.prune_former(now);
    }

    /// How many addresses the pool remembers a last holder for.
    #[must_use]
    pub fn last_holders(&self) -> usize {
        self.last_holder.len()
    }

    /// How long the released address last drawn for a new key had rested
    /// (an address never held since the start is not counted: it is fully
    /// rested). For a dashboard; the alert reads [`Self::young_draws`].
    #[must_use]
    pub fn last_draw_age(&self) -> Option<Duration> {
        self.last_draw_age
    }

    /// How many addresses released by this process were handed to a new key
    /// before their flows were ended, since the start: the fallback draw,
    /// which a remote that keeps sending to the previous holder reaches.
    #[must_use]
    pub fn young_draws(&self) -> u64 {
        self.young_draws
    }

    /// Puts `addr` in the free set.
    fn free_push(&mut self, addr: Ipv4Addr) {
        self.free_pos.insert(addr, self.free.len());
        self.free.push(addr);
    }

    /// Takes `addr` out of the free set, O(1). `false` when it is not free.
    fn free_take(&mut self, addr: Ipv4Addr) -> bool {
        let Some(idx) = self.free_pos.remove(&addr) else {
            return false;
        };
        self.free.swap_remove(idx);
        if let Some(&moved) = self.free.get(idx) {
            self.free_pos.insert(moved, idx);
        }
        true
    }

    /// Record that `conn` now holds `addr`: the single place every
    /// allocation path goes through, so the last holder of an address
    /// handed out to anyone is known.
    fn hold(&mut self, conn: ConnId, addr: Ipv4Addr, owner: Option<[u8; 32]>) {
        if let Some(Some(previous)) = self.last_holder.insert(addr, owner)
            && let Some(list) = self.former.get_mut(&previous)
        {
            list.retain(|&a| a != addr);
            if list.is_empty() {
                self.former.remove(&previous);
            }
        }
        self.released_at.remove(&addr);
        self.clean.retain(|&a| a != addr);
        // A cleaning answer that comes after this would be about the
        // release before this hold, not the next one.
        self.cleaning.remove(&addr);
        self.used.hold(conn, addr, owner);
    }

    /// Take `addr` out of the free set for `pubkey`. `false` when it is not
    /// free (held, or not a pool host at all), or when something still routes
    /// traffic to it and `pubkey` was not its last holder (see
    /// [`AddressClaims`]).
    fn take_free(&mut self, addr: Ipv4Addr, pubkey: &[u8; 32]) -> bool {
        if !self.free_pos.contains_key(&addr) || self.cleaning.contains(&addr) {
            return false;
        }
        if self.claimed(addr) && !self.last_held_by(addr, pubkey) {
            return false;
        }
        if !self.free_take(addr) {
            return false;
        }
        // A sticky binding outlives the holders that came after it.
        if !self.last_held_by(addr, pubkey)
            && self.released_at.contains_key(&addr)
            && !self.clean.contains(&addr)
        {
            if self.renewal.is_some() {
                self.renewal_due.insert(addr);
            } else {
                self.young_draws += 1;
            }
        }
        true
    }

    /// A free address `pubkey`'s own sessions released last, if any: what a
    /// key that needs another address is given before any address of
    /// another key's.
    fn take_former(&mut self, pubkey: &[u8; 32]) -> Option<Ipv4Addr> {
        let mut list = self.former.remove(pubkey)?;
        let mut taken = None;
        while let Some(addr) = list.pop() {
            if self.take_free(addr, pubkey) {
                taken = Some(addr);
                break;
            }
        }
        if !list.is_empty() {
            self.former.insert(*pubkey, list);
        }
        taken
    }

    /// Drops the `former` entries that rested the reuse age: past it the
    /// address is as good for any key as for its last one, and the pool keeps
    /// no longer than that which key released which address.
    fn prune_former(&mut self, now: Instant) {
        while let Some(&(addr, at)) = self.former_order.front() {
            if now.saturating_duration_since(at) < self.reuse_age {
                break;
            }
            self.former_order.pop_front();
            if self.released_at.get(&addr) != Some(&at) {
                continue;
            }
            if let Some(Some(key)) = self.last_holder.get(&addr).copied()
                && let Some(list) = self.former.get_mut(&key)
            {
                list.retain(|&a| a != addr);
                if list.is_empty() {
                    self.former.remove(&key);
                }
            }
            // A claimed address keeps it: only that key may take it back.
            if !self.claimed(addr) {
                self.last_holder.remove(&addr);
            }
        }
    }

    /// A start whose deletion of the pool's flows did not run: the previous
    /// process's flows may still follow any address, so none counts as never
    /// held or cleaned. Every free address counts as released now, in a
    /// random order, so the fallback draw stays random, and every draw is
    /// counted young until the addresses rested and were cleaned: the gauge
    /// and the counter tell the truth.
    pub fn assume_start_flows_remain(&mut self) {
        let now = Instant::now();
        let mut order = self.free.clone();
        for i in (1..order.len()).rev() {
            let j = self.rng.bounded(i + 1);
            order.swap(i, j);
        }
        for addr in order {
            self.released_at.insert(addr, now);
            self.released.push_back((addr, now));
        }
        self.never_held.clear();
        self.clean.clear();
    }

    /// Whether the last connection that held `addr` was authenticated by
    /// `pubkey`.
    fn last_held_by(&self, addr: Ipv4Addr, pubkey: &[u8; 32]) -> bool {
        self.last_holder.get(&addr) == Some(&Some(*pubkey))
    }

    /// Whether something outside the pool still routes traffic to `addr`
    /// (see [`AddressClaims`]).
    fn claimed(&self, addr: Ipv4Addr) -> bool {
        self.claims
            .as_ref()
            .is_some_and(|claims| claims.0.is_claimed(addr))
    }

    /// Remove and return a free unclaimed host for a new key, or `None` when
    /// there is none, in this order: a host never held since the start, at
    /// random; a host that rested the reuse age and whose flows were ended
    /// ([`Self::clean_requests`]), at random; the host released longest ago,
    /// counted as a young draw; and, when every released host is claimed or
    /// being cleaned, any free host, the price of never refusing a session
    /// while a host is free. The draws are random so that an address says
    /// nothing about the order of arrivals and a client cannot aim at the
    /// address another just left.
    ///
    /// Cost, every draw: at most [`DRAW_TRIES`] random probes in each of the
    /// two lists, each reading the claim (which scans the NAT-PMP table),
    /// then the front of the release deque, O(1) amortised, skipping a stale
    /// entry, a claimed address or one being cleaned. No sort.
    fn pop_random(&mut self) -> Option<Ipv4Addr> {
        let now = Instant::now();
        // Never held since the start: the start-up deletion ended every flow
        // of the pool, and no session of this process followed it since.
        let mut tries = self.never_held.len().min(DRAW_TRIES);
        while tries > 0 && !self.never_held.is_empty() {
            let idx = self.rng.bounded(self.never_held.len());
            let addr = self.never_held[idx];
            if !self.free_pos.contains_key(&addr) || self.released_at.contains_key(&addr) {
                self.never_held.swap_remove(idx);
                continue;
            }
            tries -= 1;
            if !self.claimed(addr) {
                self.never_held.swap_remove(idx);
                return Some(self.take_for_new_key(addr, now));
            }
        }
        let mut tries = self.clean.len().min(DRAW_TRIES);
        while tries > 0 && !self.clean.is_empty() {
            let idx = self.rng.bounded(self.clean.len());
            let addr = self.clean[idx];
            if !self.free_pos.contains_key(&addr) {
                self.clean.swap_remove(idx);
                continue;
            }
            tries -= 1;
            if !self.claimed(addr) {
                return Some(self.take_for_new_key(addr, now));
            }
        }
        let mut idx = 0;
        while idx < self.released.len() {
            let (addr, at) = self.released[idx];
            if self.released_at.get(&addr) != Some(&at) {
                if idx == 0 {
                    self.released.pop_front();
                } else {
                    idx += 1;
                }
                continue;
            }
            if self.claimed(addr) || self.cleaning.contains(&addr) {
                idx += 1;
                continue;
            }
            return Some(self.take_for_new_key(addr, now));
        }
        let addr = self
            .free
            .iter()
            .copied()
            .find(|&a| !self.claimed(a) && !self.cleaning.contains(&a))
            .or_else(|| self.free.iter().copied().find(|&a| !self.claimed(a)))?;
        Some(self.take_for_new_key(addr, now))
    }

    /// Takes `addr` out for a new key, counting a young draw when this
    /// process released it and its flows were not ended since.
    fn take_for_new_key(&mut self, addr: Ipv4Addr, now: Instant) -> Ipv4Addr {
        self.free_take(addr);
        let cleaned = self.clean.contains(&addr);
        if let Some(at) = self.released_at.get(&addr) {
            self.last_draw_age = Some(now.saturating_duration_since(*at));
            if !cleaned {
                if self.renewal.is_some() {
                    self.renewal_due.insert(addr);
                } else {
                    self.young_draws += 1;
                }
            }
        }
        addr
    }

    /// The deployer ends a young draw's earlier flows before the new key's
    /// first packet: an address drawn for a new key that this process
    /// released and did not clean owes a renewal ([`Self::renewal_step`])
    /// until one succeeds or a cleaning ends its flows, and counts as a young
    /// draw only when a renewal fails ([`Self::renewal_done`]). Call it once,
    /// on a freshly built pool.
    pub fn set_address_renewal(&mut self, renewal: Arc<dyn AddressRenewal>) {
        self.renewal = Some(Renewal(renewal));
    }

    /// What a setup holding `addr` does before routing it: nothing, run the
    /// renewal `addr` owes, or wait for the setup running it. A renewal
    /// whose runner was dropped is run again. [`renew_before_routing`]
    /// drives it.
    #[must_use]
    pub fn renewal_step(&mut self, addr: Ipv4Addr) -> Option<RenewalStep> {
        if !self.renewal_due.contains(&addr) {
            return None;
        }
        let renewal = Arc::clone(&self.renewal.as_ref()?.0);
        if let Some(answer) = self.renewing.get(&addr)
            && answer.has_changed().is_ok()
        {
            return Some(RenewalStep::Wait(answer.clone()));
        }
        let (done, answer) = watch::channel(None);
        self.renewing.insert(addr, answer);
        Some(RenewalStep::Run(renewal, done))
    }

    /// The renewal of `addr` a [`RenewalStep::Run`] ran answered: a failure
    /// leaves the address carrying its previous holder's flows, a young
    /// draw, and the renewal stays owed.
    pub fn renewal_done(&mut self, addr: Ipv4Addr, ok: bool) {
        self.renewing.remove(&addr);
        if ok {
            self.renewal_due.remove(&addr);
            self.renewed_draws += 1;
        } else {
            self.young_draws += 1;
        }
    }

    /// How many young draws had their earlier flows ended by a renewal.
    #[must_use]
    pub fn renewed_draws(&self) -> u64 {
        self.renewed_draws
    }

    /// Allocate an IPv4 for `conn`. Idempotent : if `conn` is already
    /// in the `used` map, returns the same address without consuming a
    /// fresh entry. Returns `None` when the pool is exhausted.
    pub fn allocate(&mut self, conn: ConnId) -> Option<Ipv4Addr> {
        if let Some(addr) = self.used.address_of(conn) {
            return Some(addr);
        }
        if self.awaiting_start {
            return None;
        }
        let addr = self.pop_random()?;
        self.hold(conn, addr, None);
        Some(addr)
    }

    /// Allocate an IPv4 keyed on the client's
    /// Ed25519 pubkey so reconnects from the same identity land on the
    /// same address (best-effort). Hint-less wire requests resolve here
    /// ([`SessionIntent::Legacy`]): the historical same-pubkey sharing
    /// semantics, byte-for-byte, so every deployed client is unaffected.
    ///
    /// Resolution order :
    /// 1. Already allocated for this `conn` ? Return the same address
    ///    (idempotent, mirrors [`Self::allocate`]).
    /// 2. Sticky binding for `pubkey` exists AND the bound address is
    ///    still in the `free` queue ? Remove it from `free`, install
    ///    in `used`, return it.
    /// 3. Otherwise fall back to a fresh FIFO pop, install the new
    ///    binding so the next reconnect attempts stickiness.
    ///
    /// Returns `None` only on full exhaustion (no sticky address
    /// available AND `free` queue is empty).
    pub fn allocate_for_pubkey(&mut self, conn: ConnId, pubkey: [u8; 32]) -> Option<Ipv4Addr> {
        self.allocate_for_pubkey_with_intent(conn, pubkey, SessionIntent::Legacy)
    }

    /// Connections currently holding `ip` (bonded siblings of one session
    /// after per-session allocation). Feeds the v6 allocator's
    /// [`SessionIntentV6::Join`] so a joining connection shares its
    /// siblings' interface ID, and lets tests observe sharing directly.
    #[must_use]
    pub fn conns_holding(&self, ip: Ipv4Addr) -> Vec<ConnId> {
        self.used.holders(ip).to_vec()
    }

    /// True when `ip` is live-held by at least one connection whose
    /// authenticated owner is `pubkey`.
    pub(crate) fn held_by_pubkey(&self, ip: Ipv4Addr, pubkey: &[u8; 32]) -> bool {
        self.used.held_by(ip, pubkey)
    }

    /// [`Self::allocate_for_pubkey`] with an explicit session-placement
    /// intent (see [`SessionIntent`]). This is where the two-live-sessions
    /// downlink collision is structurally closed: a [`SessionIntent::Fresh`]
    /// request never lands on an inner IP that another live session of the
    /// same key holds, so the downlink route key (the inner IP) identifies
    /// exactly one session.
    pub fn allocate_for_pubkey_with_intent(
        &mut self,
        conn: ConnId,
        pubkey: [u8; 32],
        intent: SessionIntent,
    ) -> Option<Ipv4Addr> {
        if let Some(addr) = self.used.address_of(conn) {
            return Some(addr);
        }
        if self.awaiting_start {
            return None;
        }
        if let SessionIntent::Join(target) = intent {
            // Owner-gated join: the hint names an address, only the
            // authenticated key of its current holders authorizes it
            // (bonded secondary, overlap or fast reconnect of that session).
            if self.held_by_pubkey(target, &pubkey) {
                self.hold(conn, target, Some(pubkey));
                return Some(target);
            }
            // Clean-close reconnect: the remembered address is free and
            // still sticky-bound to this wallet, or it still carries
            // forwards a session of this wallet left on it (a second
            // session, whose address the sticky binding does not follow).
            let own = self.sticky.get(&pubkey) == Some(&target)
                || (self.claimed(target) && self.last_held_by(target, &pubkey));
            if own && self.take_free(target, &pubkey) {
                self.hold(conn, target, Some(pubkey));
                return Some(target);
            }
            // Stale or foreign target: degrade to Fresh below. Never to
            // legacy sharing (a mis-aimed join must not co-house sessions),
            // and never to another key's address (no targeted squatting of a
            // departed client's address and its NAT-PMP window).
        }
        if let Some(preferred) = self.sticky.get(&pubkey).copied() {
            if self.take_free(preferred, &pubkey) {
                self.hold(conn, preferred, Some(pubkey));
                return Some(preferred);
            }
            // Same-pubkey SHARING, hint-less requests only: the sticky
            // address is still held by one or more connections of this same
            // identity. For a deployed client that cannot declare intent
            // this covers two cases that must both keep the SAME inner IP:
            //   * bonded multi-connection sessions (N connections of one
            //     identity dialed together, all needing the same IP so
            //     the exit can fan its TUN downlink across them);
            //   * a reconnect that raced the old session's teardown
            //     (force_reconnect redials within ~50 ms).
            // One identity = one tunnel IP, but that tunnel may ride
            // several connections: the address is SHARED (a new `used`
            // entry is added, the existing holders are left intact)
            // rather than taken over. The IP only returns to `free` once
            // the LAST holder releases (refcounted in `release`). Never
            // evict the prior holder here: each secondary would kick its
            // sibling out of `used`, and the first release would push the
            // still-shared IP back to `free` where it could be re-handed to
            // a different pubkey.
            // A Fresh (or degraded Join) intent skips this: an independent
            // session gets its own address so the downlink route key never
            // spans two live sessions.
            if matches!(intent, SessionIntent::Legacy) && self.held_by_pubkey(preferred, &pubkey) {
                self.hold(conn, preferred, Some(pubkey));
                return Some(preferred);
            }
        }
        // A key that needs another address first gets one its own sessions
        // released: one key never touches more addresses than it has had
        // sessions at once, so cycling overlapping sessions harvests nothing.
        let addr = match self.take_former(&pubkey) {
            Some(addr) => addr,
            None => self.pop_random()?,
        };
        self.hold(conn, addr, Some(pubkey));
        self.bind_sticky(pubkey, addr);
        Some(addr)
    }

    /// Make `addr` the address `pubkey`'s next hint-less reconnect is served,
    /// after `pubkey` was just handed `addr` by a path that is not already
    /// its sticky binding.
    fn bind_sticky(&mut self, pubkey: [u8; 32], addr: Ipv4Addr) {
        // Self-cleaning: when recycling an
        // address that another pubkey previously held a sticky binding
        // for, drop the stale binding so the sticky map never holds
        // more than one owner per IP. The scan is O(sticky.len()) but
        // sticky.len() ≤ pool.capacity() by induction, so it runs in
        // a few hundred ops for a /24. The `stale != pubkey` guard keeps
        // a caller from ever evicting `pubkey`'s own binding.
        let stale_owner = self
            .sticky
            .iter()
            .find_map(|(k, &ip)| if ip == addr { Some(*k) } else { None });
        if let Some(stale) = stale_owner
            && stale != pubkey
        {
            self.sticky.remove(&stale);
        }
        // Binding-move guard: a session-fresh allocation forced by a LIVE
        // incumbent must not steal the wallet's sticky binding, else a later
        // hint-less reconnect of the incumbent would land on this new
        // session's address and recreate the collision.
        let incumbent_live = self
            .sticky
            .get(&pubkey)
            .is_some_and(|&ip| self.held_by_pubkey(ip, &pubkey));
        if !incumbent_live {
            self.sticky.insert(pubkey, addr);
        }
    }

    /// Make `to` the key that owns everything `from` owns: the live
    /// connections it authenticated, its sticky binding (replacing any binding
    /// `to` had, which only a session that already ended can have left), and
    /// its claim on an address something still routes to.
    ///
    /// A token session's lease moves to a fresh serial at every epoch, and a
    /// client that reconnects presents the current serial, not the one its
    /// session was admitted on. Without this, the reconnect is a stranger to
    /// the pool and loses its address, and with it the port forwards its
    /// departed address still holds until the deployer's reaper runs.
    pub fn transfer_owner(&mut self, from: [u8; 32], to: [u8; 32]) {
        if from == to {
            return;
        }
        self.used.transfer_owner(&from, to);
        if let Some(addr) = self.sticky.remove(&from) {
            self.sticky.retain(|_, bound| *bound != addr);
            self.sticky.insert(to, addr);
        }
        for holder in self.last_holder.values_mut() {
            if *holder == Some(from) {
                *holder = Some(to);
            }
        }
        // The rotated-away key's former addresses are the new key's now: one
        // list per address, and no list left behind under a key that is gone.
        if let Some(list) = self.former.remove(&from) {
            self.former.entry(to).or_default().extend(list);
        }
    }

    /// How many keys have a list of former addresses (for tests and metrics).
    #[must_use]
    pub fn former_keys(&self) -> usize {
        self.former.len()
    }

    /// Release a previously-allocated address. Idempotent on unknown
    /// `conn`. Released IPs go back to the free set; the next allocate
    /// draws a random host, so a freshly-reconnected client does not
    /// deterministically land on the exact same address.
    pub fn release(&mut self, conn: ConnId) {
        // Refcounted: only return the address to the free pool when
        // NO other connection still holds it. Bonded multi-connection
        // sessions (and a reconnect overlapping its predecessor)
        // share one inner IP across several `used` entries; pushing
        // it to `free` while a sibling still uses it would let the
        // allocator re-hand it to a DIFFERENT identity = collision.
        let owner = self.used.owner_of(conn).copied();
        if let Some((addr, true)) = self.used.release(conn)
            && !self.serves(addr)
        {
            let now = Instant::now();
            self.released_at.insert(addr, now);
            self.released.push_back((addr, now));
            if let Some(key) = owner {
                self.former.entry(key).or_default().push(addr);
            }
            // Every release, keyed or not, so its last holder is forgotten
            // once it rested.
            self.former_order.push_back((addr, now));
            self.prune_former(now);
            self.free_push(addr);
            // Stale entries (addresses taken since) are dropped from the
            // front as they come; a long-resting address at the front keeps
            // the ones behind it, so compact when they outnumber the live
            // releases twice over.
            while self
                .released
                .front()
                .is_some_and(|(a, at)| self.released_at.get(a) != Some(at))
            {
                self.released.pop_front();
            }
            if self.released.len() > 2 * self.released_at.len() + 64 {
                let live = &self.released_at;
                self.released.retain(|(a, at)| live.get(a) == Some(at));
            }
        }
    }

    /// Number of free host slots, including any the deployer's
    /// [`AddressClaims`] keep out of the draw for now. Useful for ops
    /// dashboards and exhaustion warnings.
    #[must_use]
    pub fn free_count(&self) -> usize {
        self.free.len()
    }

    /// Number of host slots currently held by live connections.
    #[must_use]
    pub fn used_count(&self) -> usize {
        self.used.len()
    }

    /// Number of sticky pubkey bindings currently
    /// recorded. Useful for an ops dashboard "how many recent clients
    /// would land on their previous IP if they reconnected now" and as
    /// a regression gate on the self-cleaning invariant (the value MUST
    /// stay ≤ subnet host capacity).
    #[must_use]
    pub fn sticky_count(&self) -> usize {
        self.sticky.len()
    }

    /// Network address (e.g. `10.66.0.0` for `10.66.0.0/24`).
    #[must_use]
    pub fn network(&self) -> Ipv4Addr {
        self.network
    }

    /// Subnet prefix length.
    #[must_use]
    pub fn prefix_len(&self) -> u8 {
        self.prefix_len
    }

    /// Gateway address (exit-side TUN host).
    #[must_use]
    pub fn gateway(&self) -> Ipv4Addr {
        self.gateway
    }

    /// Declare one more prefix of the exit's own service addresses on the
    /// tunnel side, besides the gateway (for example resolvers bound on the
    /// tunnel interface). The destination gate refuses every non-global
    /// destination and every pool peer except the gateway and these
    /// prefixes. A prefix inside the pool leaves it: its free hosts at once,
    /// a held one when its last connection releases it, so no session can
    /// ever hold the address a resolver answers on.
    pub fn add_service_prefix_v4(&mut self, network: Ipv4Addr, prefix_len: u8) {
        self.service_prefixes.push((network, prefix_len));
        self.free
            .retain(|&addr| !in_prefix_v4(network, prefix_len, addr));
        self.free_pos = self.free.iter().enumerate().map(|(i, &a)| (a, i)).collect();
    }

    /// Every declared service prefix, in declaration order.
    #[must_use]
    pub fn service_prefixes_v4(&self) -> &[(Ipv4Addr, u8)] {
        &self.service_prefixes
    }

    fn serves(&self, addr: Ipv4Addr) -> bool {
        self.service_prefixes
            .iter()
            .any(|&(network, prefix_len)| in_prefix_v4(network, prefix_len, addr))
    }
}

/// How many sticky bindings the v6 pool keeps; past it the resting ones go.
pub const MAX_V6_BINDINGS: usize = 65_536;

/// Multi-hop IPv6 pool allocator over a `/64` ULA prefix (default
/// `fdcc:f:1::/64`, RFC 4193). Companion to [`IpAllocator`] for the
/// dual-stack multi-hop control `/v2` (cf. `docs/31-MULTIHOP-IPV6-V2-DESIGN.md`).
///
/// A `/64` carries 2^64 host slots, so - unlike the v4 allocator - the
/// free hosts are **not** enumerated into a queue. A fresh offset is a
/// RANDOM interface ID drawn from an OS-seeded PRNG (never a monotonic
/// counter: arrival order must not be a positional signal, same
/// anti-correlation rationale as the v4 allocator), avoiding the reserved
/// offsets `0` (network) and `1` (gateway) and any live one. An offset is
/// never handed to another key: a released one is kept only for the key
/// whose sticky binding names it, so the kernel's flows of a departed
/// session, which follow the address, reach nobody else. A /64 has room for
/// fresh offsets for the life of any process: a fresh draw collides with
/// one of `n` offsets ever used with probability `n / 2^64`.
///
/// The sticky-by-pubkey semantics mirror [`IpAllocator::allocate_for_pubkey`]
/// exactly: a reconnecting identity lands on its previous interface ID as
/// long as that offset is still recycled (not held by another live conn),
/// and the sticky map self-cleans so its size stays bounded by the count
/// of in-use offsets - never by the number of distinct pubkeys ever seen.
///
/// INV-4 (anti-correlation, cf. `docs/30`): the address is allocated by
/// the exit, **never** derived from the client key. Stickiness is keyed
/// on the pubkey only in volatile memory and resets at process restart,
/// so it leaves no on-disk per-client identifier.
#[derive(Debug)]
pub struct IpAllocatorV6 {
    /// `/64` network prefix; the low 64 bits are zeroed.
    network: Ipv6Addr,
    /// Gateway address (network offset `1`), owned by the exit-side TUN.
    gateway: Ipv6Addr,
    rng: SplitMix64,
    /// Released offsets kept for the key whose sticky binding names them,
    /// at most one per binding, so bounded by [`MAX_V6_BINDINGS`].
    recycled: HashSet<u64>,
    /// Live allocations and the pubkey behind each, mirror of
    /// [`IpAllocator::used`].
    used: Holdings<u64>,
    sticky: HashMap<[u8; 32], u64>,
    /// The keys in the order they were bound, oldest first, for
    /// `trim_bindings`.
    order: std::collections::VecDeque<[u8; 32]>,
}

impl IpAllocatorV6 {
    /// Build a `/64` pool from `network_ipv6`. The low 64 bits of
    /// `network_ipv6` are masked off, so passing any address inside the
    /// prefix (e.g. the gateway) normalises to the canonical network.
    /// The gateway is fixed at offset `1` (`<prefix>::1`).
    #[must_use]
    pub fn new(network_ipv6: Ipv6Addr) -> Self {
        Self::with_seed(network_ipv6, os_seed())
    }

    /// Build a `/64` pool with an explicit PRNG seed. Tests use this to
    /// drive random offset selection deterministically; production goes
    /// through [`Self::new`], which seeds from OS entropy.
    #[must_use]
    pub fn with_seed(network_ipv6: Ipv6Addr, seed: u64) -> Self {
        // Mask the low 64 bits (interface ID) to the canonical network.
        let net_u128 = u128::from(network_ipv6) & (u128::MAX << 64);
        let network = Ipv6Addr::from(net_u128);
        let gateway = Ipv6Addr::from(net_u128 | 1);
        Self {
            network,
            gateway,
            rng: SplitMix64::new(seed),
            recycled: HashSet::new(),
            used: Holdings::new(),
            sticky: HashMap::new(),
            order: std::collections::VecDeque::new(),
        }
    }

    /// Compose the full address for an interface-ID `offset` inside the
    /// pool prefix.
    fn addr_of(&self, offset: u64) -> Ipv6Addr {
        Ipv6Addr::from(u128::from(self.network) | u128::from(offset))
    }

    /// Mint a fresh RANDOM interface-ID offset, avoiding the reserved low
    /// ids (`0`, `1`), any live one and any kept for its key: a released
    /// offset is never handed to another session.
    /// Returns `None` only after an astronomically improbable run of
    /// collisions - a `/64` is never exhausted in any real deployment.
    fn pop_offset(&mut self) -> Option<u64> {
        for _ in 0..64 {
            let offset = self.rng.next_u64();
            if offset < 2 || self.used.is_held(offset) || self.recycled.contains(&offset) {
                continue;
            }
            return Some(offset);
        }
        None
    }

    /// Allocate an IPv6 for `conn`. Idempotent on a known `ConnId`
    /// (returns the same address without consuming a fresh offset).
    pub fn allocate(&mut self, conn: ConnId) -> Option<Ipv6Addr> {
        if let Some(offset) = self.used.address_of(conn) {
            return Some(self.addr_of(offset));
        }
        let offset = self.pop_offset()?;
        self.used.hold(conn, offset, None);
        Some(self.addr_of(offset))
    }

    /// Allocate an IPv6 keyed on the client's Ed25519 pubkey so
    /// reconnects from the same identity land on the same interface ID
    /// (best-effort). Mirrors [`IpAllocator::allocate_for_pubkey`]:
    ///
    /// 1. Already allocated for this `conn` ? Return the same address.
    /// 2. Sticky offset for `pubkey` kept for it (not live) ? Reuse it.
    /// 3. Otherwise mint a fresh offset and record the new binding.
    pub fn allocate_for_pubkey(&mut self, conn: ConnId, pubkey: [u8; 32]) -> Option<Ipv6Addr> {
        self.allocate_for_pubkey_with_intent(conn, pubkey, SessionIntentV6::Legacy)
    }

    /// [`Self::allocate_for_pubkey`] with an explicit session-placement
    /// intent, mirror of [`IpAllocator::allocate_for_pubkey_with_intent`]
    /// (see [`SessionIntentV6`] for how the caller projects the v4
    /// decision onto the v6 pool).
    pub fn allocate_for_pubkey_with_intent(
        &mut self,
        conn: ConnId,
        pubkey: [u8; 32],
        intent: SessionIntentV6<'_>,
    ) -> Option<Ipv6Addr> {
        if let Some(offset) = self.used.address_of(conn) {
            return Some(self.addr_of(offset));
        }
        if let SessionIntentV6::Join(siblings) = intent {
            // Owner-gated join, mirror of the v4 allocator: share the
            // interface ID a same-key sibling connection holds. A sibling
            // owned by another key is never joined; no usable sibling
            // degrades to Fresh below.
            let shared = siblings.iter().find_map(|&c| {
                (self.used.owner_of(c) == Some(&pubkey))
                    .then(|| self.used.address_of(c))
                    .flatten()
            });
            if let Some(offset) = shared {
                self.used.hold(conn, offset, Some(pubkey));
                return Some(self.addr_of(offset));
            }
        }
        if let Some(&preferred) = self.sticky.get(&pubkey) {
            if self.recycled.remove(&preferred) {
                self.used.hold(conn, preferred, Some(pubkey));
                return Some(self.addr_of(preferred));
            }
            // Same-pubkey SHARING, hint-less requests only, mirror of the
            // v4 allocator: bonded multi-connection sessions (and a
            // reconnect overlapping its predecessor) of one identity share
            // a single interface ID across several `used` entries. The
            // offset only returns to the recycle queue once the LAST holder
            // releases. Never evict the prior holder here, it breaks bonding
            // exactly as in the v4 allocator. A Fresh (or degraded Join)
            // intent skips this so an independent session gets its own
            // interface ID.
            if matches!(intent, SessionIntentV6::Legacy) && self.held_by_pubkey(preferred, &pubkey)
            {
                self.used.hold(conn, preferred, Some(pubkey));
                return Some(self.addr_of(preferred));
            }
        }
        let offset = self.pop_offset()?;
        self.used.hold(conn, offset, Some(pubkey));
        // A fresh offset is never another key's (offsets are not reissued),
        // so there is no stale binding to clean; a key rotating on every
        // reconnect is bounded by `trim_bindings` instead.
        // Binding-move guard, mirror of the v4 allocator: never steal the
        // sticky binding from a live incumbent session.
        let incumbent_live = self
            .sticky
            .get(&pubkey)
            .is_some_and(|&o| self.held_by_pubkey(o, &pubkey));
        if !incumbent_live {
            // The key's previous offset, if it rested, now serves nobody.
            if let Some(old) = self.sticky.insert(pubkey, offset) {
                self.recycled.remove(&old);
            }
            self.order.push_back(pubkey);
            self.trim_bindings();
        }
        Some(self.addr_of(offset))
    }

    /// True when `offset` is live-held by at least one connection whose
    /// authenticated owner is `pubkey`.
    fn held_by_pubkey(&self, offset: u64, pubkey: &[u8; 32]) -> bool {
        self.used.held_by(offset, pubkey)
    }

    /// See [`IpAllocator::transfer_owner`].
    pub fn transfer_owner(&mut self, from: [u8; 32], to: [u8; 32]) {
        if from == to {
            return;
        }
        self.used.transfer_owner(&from, to);
        if let Some(offset) = self.sticky.remove(&from) {
            self.sticky.retain(|_, bound| *bound != offset);
            self.sticky.insert(to, offset);
            self.order.push_back(to);
            self.trim_bindings();
        }
    }

    /// Release a previously-allocated address. Idempotent on unknown
    /// `conn`. The freed interface ID is kept only for the key whose sticky
    /// binding names it, for that key's reconnect; no other session is ever
    /// given it.
    pub fn release(&mut self, conn: ConnId) {
        // Refcounted (mirror of the v4 allocator): only recycle the
        // interface ID once no other connection still holds it, so a
        // bonded sibling sharing the offset never has it recycled out
        // from under it.
        let owner = self.used.owner_of(conn).copied();
        if let Some((offset, true)) = self.used.release(conn)
            && owner.is_some_and(|key| self.sticky.get(&key) == Some(&offset))
        {
            self.recycled.insert(offset);
        }
    }

    /// Drops resting bindings past [`MAX_V6_BINDINGS`], with their kept
    /// offsets: a client rotating its key on every reconnect cannot grow the
    /// exit's memory, and a dropped offset is never handed out again either.
    fn trim_bindings(&mut self) {
        // The order may name a key twice (it re-bound) or a key whose
        // binding left: rebuilt when it doubles, so it stays O(bindings).
        if self.order.len() > 2 * MAX_V6_BINDINGS {
            self.order = self.sticky.keys().copied().collect();
        }
        let mut tries = self.order.len();
        while self.sticky.len() > MAX_V6_BINDINGS && tries > 0 {
            tries -= 1;
            let Some(key) = self.order.pop_front() else {
                return;
            };
            let Some(&offset) = self.sticky.get(&key) else {
                continue;
            };
            if self.used.is_held(offset) {
                self.order.push_back(key);
                continue;
            }
            self.sticky.remove(&key);
            self.recycled.remove(&offset);
        }
    }

    /// Number of interface IDs currently held by live connections.
    #[must_use]
    pub fn used_count(&self) -> usize {
        self.used.len()
    }

    /// Number of released interface IDs kept for the key whose sticky
    /// binding names them. Unlike the v4 `free_count`, this is *not* the pool
    /// capacity (a `/64` is effectively unbounded).
    #[must_use]
    pub fn recycled_count(&self) -> usize {
        self.recycled.len()
    }

    /// Number of sticky pubkey bindings currently recorded. Regression
    /// gate on the self-cleaning invariant (MUST stay ≤ the count of
    /// distinct in-use interface IDs).
    #[must_use]
    pub fn sticky_count(&self) -> usize {
        self.sticky.len()
    }

    /// `/64` network address (low 64 bits zeroed).
    #[must_use]
    pub fn network(&self) -> Ipv6Addr {
        self.network
    }

    /// Gateway address (exit-side TUN host, `<prefix>::1`).
    #[must_use]
    pub fn gateway(&self) -> Ipv6Addr {
        self.gateway
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 0);
    const GW: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);

    #[test]
    fn allocate_returns_distinct_addresses() {
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let a = pool.allocate(1).expect("first allocate");
        let b = pool.allocate(2).expect("second allocate");
        assert_ne!(a, b);
        assert_ne!(a, GW);
        assert_ne!(b, GW);
    }

    #[test]
    fn fresh_allocation_is_not_fifo_lowest_host_sequence() {
        // Anti-correlation (Mullvad exit-fingerprint lesson): a fresh,
        // non-sticky allocation must NOT be a deterministic function of
        // arrival order. The old FIFO handed out the lowest free host
        // first (.2, .3, .4, ...), a weak but real positional signal.
        // Selection is now an OS-seeded random draw, so the first N
        // addresses are not the ascending prefix of the pool.
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x1234_5678).expect("/24 pool builds");
        let got: Vec<Ipv4Addr> = (0..6)
            .map(|c| pool.allocate(c).expect("allocate"))
            .collect();
        let ascending: Vec<Ipv4Addr> = (2..8).map(|h| Ipv4Addr::new(10, 66, 0, h)).collect();
        assert_ne!(
            got, ascending,
            "fresh allocations must not be the FIFO ascending lowest-host sequence"
        );
        // Still a valid permutation of pool hosts: all distinct, none the gateway.
        let mut sorted = got.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), got.len(), "addresses must be distinct");
        assert!(!got.contains(&GW), "gateway must never be handed out");
    }

    #[test]
    fn selection_never_consults_the_client_identifier() {
        // Guardrail for the latent egress-pool trap: the address a session
        // lands on must be independent of any stable client identifier. Two
        // identically-seeded pools handed two WILDLY different pubkeys on a
        // first (non-sticky) allocate return the SAME address, proving the
        // draw is the RNG state alone and never a function of the pubkey.
        let mut a = IpAllocator::with_seed(NET, 24, GW, 0xABCD_EF01).expect("pool a");
        let mut b = IpAllocator::with_seed(NET, 24, GW, 0xABCD_EF01).expect("pool b");
        let ip_a = a.allocate_for_pubkey(1, [0x00; 32]).expect("alloc a");
        let ip_b = b.allocate_for_pubkey(1, [0xFF; 32]).expect("alloc b");
        assert_eq!(
            ip_a, ip_b,
            "the allocated address must depend on RNG state only, never on the pubkey"
        );
    }

    #[test]
    fn draining_the_pool_yields_every_host_exactly_once() {
        // The random-pick refactor must remain a faithful allocator: a full
        // drain still covers every usable host exactly once (no gaps, no
        // duplicates, gateway excluded), so randomness never loses capacity.
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x9999).expect("/24 pool builds");
        let capacity = pool.free_count();
        let mut seen = std::collections::HashSet::new();
        for c in 0..capacity as u64 {
            let ip = pool.allocate(c).expect("allocate within capacity");
            assert!(seen.insert(ip), "every host handed out at most once: {ip}");
            assert_ne!(ip, GW);
        }
        assert!(
            pool.allocate(9999).is_none(),
            "pool exhausted after full drain"
        );
        assert_eq!(seen.len(), capacity, "the drain covered the whole pool");
    }

    #[test]
    fn allocate_skips_gateway() {
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        for _ in 0..pool.free_count() {
            let addr = pool.allocate(rand_dummy_id()).expect("allocate");
            assert_ne!(
                addr, GW,
                "allocator must never hand out the gateway address"
            );
        }
    }

    #[test]
    fn a_service_prefix_inside_the_pool_is_never_allocated() {
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let services = Ipv4Addr::new(10, 66, 0, 192);
        pool.add_service_prefix_v4(services, 26);
        let mut handed = 0;
        let mut conn = 0;
        while let Some(addr) = pool.allocate(conn) {
            assert!(
                u32::from(addr) & 0xFFFF_FFC0 != u32::from(services),
                "{addr} is one of the exit's own service addresses: a session holding it shadows the resolver"
            );
            handed += 1;
            conn += 1;
        }
        // 254 hosts, minus the gateway, minus the 63 of .192/26 below the
        // broadcast address the pool never held.
        assert_eq!(handed, 253 - 63);
    }

    #[test]
    fn a_service_address_held_before_its_declaration_never_returns_to_the_pool() {
        let mut pool = IpAllocator::new(NET, 29, GW).expect("/29 pool builds");
        let mut conn = 0;
        while pool.allocate(conn).is_some() {
            conn += 1;
        }
        pool.add_service_prefix_v4(Ipv4Addr::new(10, 66, 0, 4), 30);
        for held in 0..conn {
            pool.release(held);
        }
        let mut again = Vec::new();
        while let Some(addr) = pool.allocate(100 + again.len() as ConnId) {
            again.push(addr);
        }
        again.sort();
        assert_eq!(
            again,
            [Ipv4Addr::new(10, 66, 0, 2), Ipv4Addr::new(10, 66, 0, 3)],
            "a released address of a declared service prefix stays out of the pool"
        );
    }

    #[test]
    fn every_declared_service_prefix_is_reported() {
        let mut pool = IpAllocator::new(NET, 16, GW).expect("/16 pool builds");
        pool.add_service_prefix_v4(Ipv4Addr::new(100, 64, 0, 0), 26);
        pool.add_service_prefix_v4(Ipv4Addr::new(10, 66, 255, 0), 26);
        assert_eq!(
            pool.service_prefixes_v4(),
            [
                (Ipv4Addr::new(100, 64, 0, 0), 26),
                (Ipv4Addr::new(10, 66, 255, 0), 26)
            ]
        );
    }

    #[test]
    fn idempotent_allocate_for_same_conn() {
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let first = pool.allocate(7).expect("first allocate");
        let second = pool.allocate(7).expect("second allocate same conn");
        assert_eq!(
            first, second,
            "allocate is idempotent on a known ConnId - same address"
        );
        assert_eq!(pool.used_count(), 1, "same conn must not double-consume");
    }

    #[test]
    fn release_returns_address_to_pool() {
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let initial_free = pool.free_count();
        let _addr = pool.allocate(1).expect("allocate");
        assert_eq!(pool.free_count(), initial_free - 1);
        pool.release(1);
        assert_eq!(
            pool.free_count(),
            initial_free,
            "release must return the address"
        );
        assert_eq!(pool.used_count(), 0);
    }

    #[test]
    fn release_unknown_conn_is_noop() {
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let initial_free = pool.free_count();
        pool.release(999); // never allocated
        assert_eq!(pool.free_count(), initial_free);
    }

    #[test]
    fn exhaustion_returns_none() {
        // /29 = 8 addresses, network + broadcast reserved, gateway
        // reserved, so 5 usable hosts.
        let net = Ipv4Addr::new(10, 0, 0, 0);
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let mut pool = IpAllocator::new(net, 29, gw).expect("/29 pool builds");
        assert_eq!(pool.free_count(), 5);
        for i in 0..5 {
            assert!(pool.allocate(i).is_some(), "allocate #{i} succeeds");
        }
        assert!(pool.allocate(99).is_none(), "exhausted pool returns None");
        assert_eq!(pool.free_count(), 0);
    }

    #[test]
    fn release_then_reallocate_serves_fresh_conn() {
        let net = Ipv4Addr::new(10, 0, 0, 0);
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let mut pool = IpAllocator::new(net, 29, gw).expect("/29 pool builds");
        for i in 0..5 {
            pool.allocate(i).expect("initial allocate");
        }
        assert!(pool.allocate(99).is_none(), "exhausted");
        pool.release(2);
        let revived = pool.allocate(99).expect("freed slot now serves new conn");
        // FIFO: the released addr goes to the tail, so the new allocate
        // pops from the head. Whatever address the new conn lands on,
        // it must not collide with any still-held conn.
        for held in 0..5 {
            if held == 2 {
                continue;
            }
            let prev = pool.allocate(held).expect("re-query idempotent");
            assert_ne!(prev, revived, "fresh allocation must not alias a held one");
        }
    }

    #[test]
    fn gateway_outside_subnet_rejected() {
        let net = Ipv4Addr::new(10, 0, 0, 0);
        let gw_outside = Ipv4Addr::new(192, 168, 1, 1);
        let err = IpAllocator::new(net, 24, gw_outside).expect_err("must reject");
        assert!(matches!(err, IpPoolError::GatewayOutsideSubnet { .. }));
    }

    #[test]
    fn invalid_prefix_rejected() {
        let net = Ipv4Addr::new(10, 0, 0, 0);
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let err = IpAllocator::new(net, 0, gw).expect_err("must reject /0");
        assert!(matches!(err, IpPoolError::InvalidPrefix { prefix_len: 0 }));
        let err = IpAllocator::new(net, 33, gw).expect_err("must reject /33");
        assert!(matches!(err, IpPoolError::InvalidPrefix { prefix_len: 33 }));
    }

    #[test]
    fn slash_30_has_one_usable_host_after_gateway() {
        // /30 = 4 addresses : network + broadcast reserved + gateway =
        // exactly 1 host slot.
        let net = Ipv4Addr::new(10, 0, 0, 0);
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let mut pool = IpAllocator::new(net, 30, gw).expect("/30 pool builds");
        assert_eq!(pool.free_count(), 1);
        let addr = pool.allocate(1).expect("single allocate");
        assert_eq!(addr, Ipv4Addr::new(10, 0, 0, 2));
        assert!(pool.allocate(2).is_none(), "second allocate exhausts");
    }

    #[test]
    fn network_normalised_from_host_bits() {
        // Caller passes a host bit set ; constructor should normalise
        // to the canonical network address (low bits zeroed).
        let inside = Ipv4Addr::new(10, 0, 0, 42);
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let pool = IpAllocator::new(inside, 24, gw).expect("constructor tolerates host bits");
        assert_eq!(pool.network(), Ipv4Addr::new(10, 0, 0, 0));
    }

    #[test]
    fn allocate_for_pubkey_first_call_installs_sticky_binding() {
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0x11u8; 32];
        let first = pool
            .allocate_for_pubkey(1, pubkey)
            .expect("first sticky allocate");
        assert_eq!(pool.used_count(), 1);
        // Same pubkey, fresh conn after release - must still resolve
        // to the same address as long as it remains in the pool.
        pool.release(1);
        assert_eq!(pool.used_count(), 0);
        let second = pool
            .allocate_for_pubkey(2, pubkey)
            .expect("sticky allocate post-release");
        assert_eq!(
            first, second,
            "pubkey-keyed allocator must hand out the same address across reconnects"
        );
    }

    #[test]
    fn allocate_for_pubkey_distinct_pubkeys_get_distinct_addresses() {
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let a = pool
            .allocate_for_pubkey(1, [0x11; 32])
            .expect("pubkey A allocate");
        let b = pool
            .allocate_for_pubkey(2, [0x22; 32])
            .expect("pubkey B allocate");
        assert_ne!(
            a, b,
            "two distinct pubkeys must end up on distinct addresses"
        );
        assert_eq!(pool.used_count(), 2);
    }

    #[test]
    fn allocate_for_pubkey_falls_back_when_sticky_ip_is_taken() {
        // /30 = exactly one usable host. Allocate it for pubkey A,
        // release it back, allocate again under pubkey B (which grabs
        // the sole free address), then reconnect with pubkey A : the
        // sticky preference points at an address that pubkey B now
        // holds, so the allocator must report exhaustion (None) rather
        // than aliasing.
        let net = Ipv4Addr::new(10, 0, 0, 0);
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let mut pool = IpAllocator::new(net, 30, gw).expect("/30 pool builds");
        let pubkey_a = [0xAA; 32];
        let pubkey_b = [0xBB; 32];
        let a_first = pool
            .allocate_for_pubkey(1, pubkey_a)
            .expect("pubkey A first allocate");
        pool.release(1);
        let b_first = pool
            .allocate_for_pubkey(2, pubkey_b)
            .expect("pubkey B grabs the freed slot");
        assert_eq!(
            a_first, b_first,
            "after release pubkey B may legitimately reuse the same address"
        );
        // pubkey A reconnects - sticky says the address it had, but
        // pubkey B holds it now. No other slot is free, so None.
        let a_reconnect = pool.allocate_for_pubkey(3, pubkey_a);
        assert!(
            a_reconnect.is_none(),
            "pubkey A must NOT alias an address currently held by another conn"
        );
    }

    #[test]
    fn allocate_for_pubkey_same_pubkey_shares_addr_with_previous_conn() {
        // Two connections of the SAME identity overlap (migration-watchdog
        // force_reconnect racing teardown, OR bonded multi-connection
        // sessions): they SHARE one inner IP. The address only returns to
        // the free pool once the LAST holder releases - releasing one
        // while the other still holds it must NOT free it (else it could
        // be re-handed to a different identity = collision).
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0xAA; 32];
        let first = pool.allocate_for_pubkey(1, pubkey).expect("first allocate");
        // No release: conn 1 is still alive when conn 2 dials.
        let second = pool
            .allocate_for_pubkey(2, pubkey)
            .expect("second allocate");
        assert_eq!(first, second, "same pubkey must share one address");
        assert_eq!(pool.used_count(), 2, "both conns hold the shared address");
        let free_before = pool.free_count();
        pool.release(1);
        assert_eq!(
            pool.free_count(),
            free_before,
            "releasing one holder must NOT free the still-shared address"
        );
        assert_eq!(pool.used_count(), 1, "the other holder keeps the address");
        pool.release(2);
        assert_eq!(
            pool.free_count(),
            free_before + 1,
            "the address returns to free only after the last holder releases"
        );
    }

    #[test]
    fn allocate_for_pubkey_bonded_fan_shares_one_ip_across_n_conns() {
        // Bonded session: 8 connections of one identity dialed together
        // must all land on the SAME inner IP and the pool must consume
        // exactly one host slot.
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0x5A; 32];
        let free0 = pool.free_count();
        let primary = pool.allocate_for_pubkey(1, pubkey).expect("primary");
        for conn in 2..=8 {
            let ip = pool
                .allocate_for_pubkey(conn, pubkey)
                .expect("bonded secondary");
            assert_eq!(ip, primary, "every bonded conn shares the primary IP");
        }
        assert_eq!(pool.used_count(), 8, "8 holders of one IP");
        assert_eq!(pool.free_count(), free0 - 1, "exactly one slot consumed");
        // Tear the bundle down; the IP comes back exactly once.
        for conn in 1..=8 {
            pool.release(conn);
        }
        assert_eq!(
            pool.free_count(),
            free0,
            "slot returns once, no double-free"
        );
        assert_eq!(pool.used_count(), 0);
    }

    #[test]
    fn allocate_for_pubkey_takeover_never_steals_from_another_pubkey() {
        // /30 = one usable host. Pubkey B holds it (live). A's stale
        // sticky binding (if any) must not let A steal B's address.
        let net = Ipv4Addr::new(10, 0, 0, 0);
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let mut pool = IpAllocator::new(net, 30, gw).expect("/30 pool builds");
        let addr = pool
            .allocate_for_pubkey(1, [0xBB; 32])
            .expect("B allocates");
        let res = pool.allocate_for_pubkey(2, [0xAA; 32]);
        assert!(res.is_none(), "A must not steal {addr} from live pubkey B");
        assert_eq!(pool.used_count(), 1);
    }

    #[test]
    fn v6_allocate_for_pubkey_same_pubkey_takes_over_offset_held_by_previous_conn() {
        let mut pool = IpAllocatorV6::new("fdcc:f:1::".parse().unwrap());
        let pubkey = [0xCC; 32];
        let first = pool.allocate_for_pubkey(1, pubkey).expect("first allocate");
        let second = pool
            .allocate_for_pubkey(2, pubkey)
            .expect("second allocate");
        assert_eq!(first, second, "same pubkey must share its v6");
        assert_eq!(pool.used_count(), 2, "both conns hold the shared v6");
        pool.release(1);
        assert_eq!(pool.used_count(), 1, "the other holder keeps the v6");
        // The shared offset must NOT be recycled while conn 2 holds it:
        // another pubkey must still get a different v6.
        let third = pool.allocate_for_pubkey(3, [0xDD; 32]).expect("fresh conn");
        assert_ne!(third, first, "another pubkey must get a different v6");
    }

    #[test]
    fn allocate_for_pubkey_idempotent_on_same_conn() {
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0x33; 32];
        let first = pool.allocate_for_pubkey(7, pubkey).expect("first allocate");
        let second = pool
            .allocate_for_pubkey(7, pubkey)
            .expect("second allocate same conn");
        assert_eq!(first, second);
        assert_eq!(pool.used_count(), 1);
    }

    #[test]
    fn release_keeps_sticky_binding_alive_for_future_reconnect() {
        // The release path returns the address to the FIFO tail but
        // does NOT clear the sticky map - that is precisely the v1.3
        // contract : sticky bindings persist across release/realloc
        // cycles for the lifetime of the process.
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0x55; 32];
        let allocated = pool
            .allocate_for_pubkey(1, pubkey)
            .expect("initial allocate");
        let initial_free = pool.free_count();
        pool.release(1);
        assert_eq!(
            pool.free_count(),
            initial_free + 1,
            "address returned to free"
        );
        // Burn through all other addresses so the FIFO order pushes
        // our previously-bound IP to a deep position. The sticky
        // lookup must still find it.
        let mut burned = Vec::new();
        for i in 100u64..200 {
            if let Some(ip) = pool.allocate(i) {
                if ip != allocated {
                    burned.push(i);
                } else {
                    // We hit the sticky address via unkeyed allocate
                    // (which can happen on a /24 with many free
                    // slots). Release it back so the sticky lookup
                    // below has something to find.
                    pool.release(i);
                    break;
                }
            } else {
                break;
            }
        }
        let revived = pool
            .allocate_for_pubkey(999, pubkey)
            .expect("sticky binding still resolves");
        assert_eq!(
            revived, allocated,
            "sticky binding survives an unrelated burst of unkeyed allocate/release"
        );
        // Cleanup so the test does not leak state across the
        // assertions above.
        for i in burned {
            pool.release(i);
        }
    }

    #[test]
    fn sticky_map_self_cleans_when_addresses_are_recycled_to_other_pubkeys() {
        // /29 = 5 usable host slots. Allocate for 5 distinct pubkeys,
        // release every conn, then allocate for 5 NEW distinct pubkeys.
        // Each fresh allocate must evict the stale binding before
        // installing the new one, so sticky.len() stays bounded by
        // pool capacity (5) instead of growing to 10.
        let net = Ipv4Addr::new(10, 0, 0, 0);
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let mut pool = IpAllocator::new(net, 29, gw).expect("/29 pool builds");
        let capacity = pool.free_count();
        assert_eq!(capacity, 5);

        // First wave : 5 distinct pubkeys take all 5 slots.
        for i in 0u8..5 {
            let mut pubkey = [0u8; 32];
            pubkey[0] = i;
            pool.allocate_for_pubkey(u64::from(i), pubkey)
                .expect("first-wave allocate");
        }
        assert_eq!(pool.sticky_count(), 5);
        assert_eq!(pool.used_count(), 5);
        assert_eq!(pool.free_count(), 0);

        // Release all 5.
        for i in 0u8..5 {
            pool.release(u64::from(i));
        }
        assert_eq!(pool.used_count(), 0);
        assert_eq!(pool.free_count(), 5);
        // Sticky map still has all 5 bindings (no release in path).
        assert_eq!(pool.sticky_count(), 5);

        // Second wave : 5 DIFFERENT pubkeys take the same 5 slots.
        // Each fresh allocate must evict the stale binding for the
        // recycled address.
        for i in 0u8..5 {
            let mut pubkey = [0u8; 32];
            pubkey[0] = 100 + i;
            pool.allocate_for_pubkey(100u64 + u64::from(i), pubkey)
                .expect("second-wave allocate");
        }

        assert_eq!(
            pool.sticky_count(),
            capacity,
            "self-cleaning invariant : sticky.len() must stay ≤ pool capacity (5), not grow to 10"
        );
    }

    #[test]
    fn sticky_eviction_does_not_remove_same_pubkey_entry() {
        // Defensive : if a fresh allocate happens to recycle an
        // address that was sticky-bound to the SAME pubkey (edge case
        // where path 2 missed for some reason - currently
        // unreachable but the guard rules out a future refactor
        // wiping the binding by mistake), we MUST keep the binding
        // after re-inserting.
        let net = Ipv4Addr::new(10, 0, 0, 0);
        let gw = Ipv4Addr::new(10, 0, 0, 1);
        let mut pool = IpAllocator::new(net, 30, gw).expect("/30 pool builds");
        let pubkey = [0x77u8; 32];
        // Inject a sticky entry pointing at the only usable address
        // WITHOUT going through the allocate path (simulates a
        // post-refactor invariant violation).
        let only_addr = Ipv4Addr::new(10, 0, 0, 2);
        pool.sticky.insert(pubkey, only_addr);
        // Now allocate for the same pubkey - path 2 catches the
        // sticky-in-free case, but as a paranoid follow-up we re-run
        // a release + allocate cycle to ensure the binding survives.
        let got = pool
            .allocate_for_pubkey(1, pubkey)
            .expect("path 2 returns the sticky address");
        assert_eq!(got, only_addr);
        assert_eq!(pool.sticky_count(), 1);
        pool.release(1);
        let got2 = pool
            .allocate_for_pubkey(2, pubkey)
            .expect("second cycle path 2 returns the sticky address");
        assert_eq!(got2, only_addr);
        assert_eq!(
            pool.sticky_count(),
            1,
            "same-pubkey reconnect must not evict its own binding"
        );
    }

    /// Just spits out a fresh id each call. The local rand_dummy_id
    /// avoids pulling in the rand crate for a single test.
    fn rand_dummy_id() -> ConnId {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(1);
        N.fetch_add(1, Ordering::Relaxed)
    }

    // ---- IPv6 allocator (multi-hop /v2) ----

    const NET6: Ipv6Addr = Ipv6Addr::new(0xfdcc, 0x000f, 0x0001, 0, 0, 0, 0, 0);
    const GW6: Ipv6Addr = Ipv6Addr::new(0xfdcc, 0x000f, 0x0001, 0, 0, 0, 0, 1);

    #[test]
    fn v6_new_normalises_network_and_pins_gateway_at_offset_one() {
        // Pass an address with host bits set - the constructor must mask
        // the low 64 bits to the canonical /64 network and put the
        // gateway at <prefix>::1.
        let inside = Ipv6Addr::new(0xfdcc, 0x000f, 0x0001, 0, 0xdead, 0xbeef, 0, 0x42);
        let pool = IpAllocatorV6::new(inside);
        assert_eq!(pool.network(), NET6, "low 64 bits must be zeroed");
        assert_eq!(pool.gateway(), GW6, "gateway is <prefix>::1");
    }

    #[test]
    fn v6_allocate_returns_distinct_addresses_skipping_reserved_offsets() {
        let mut pool = IpAllocatorV6::new(NET6);
        let a = pool.allocate(1).expect("first v6 allocate");
        let b = pool.allocate(2).expect("second v6 allocate");
        assert_ne!(a, b, "distinct connections get distinct addresses");
        // Offsets are drawn at random (anti-correlation), but 0 (network)
        // and 1 (gateway) stay reserved and are never handed out.
        for got in [a, b] {
            assert_ne!(got, pool.network(), "network address is reserved");
            assert_ne!(got, pool.gateway(), "gateway address is reserved");
            assert!(
                u128::from(got) & (u128::MAX >> 64) >= 2,
                "interface id must skip the reserved low offsets"
            );
        }
    }

    #[test]
    fn v6_idempotent_allocate_for_same_conn() {
        let mut pool = IpAllocatorV6::new(NET6);
        let first = pool.allocate(7).expect("first");
        let second = pool.allocate(7).expect("same conn");
        assert_eq!(first, second, "allocate is idempotent on a known ConnId");
        assert_eq!(pool.used_count(), 1, "same conn must not double-consume");
    }

    #[test]
    fn v6_a_released_offset_never_serves_another_session() {
        let mut pool = IpAllocatorV6::new(NET6);
        let a = pool.allocate(1).expect("allocate");
        pool.allocate(2).expect("allocate");
        pool.release(1);
        assert_eq!(pool.recycled_count(), 0, "a keyless offset is not kept");
        for conn in 3..200 {
            assert_ne!(pool.allocate(conn).expect("fresh"), a);
        }
    }

    #[test]
    fn v6_release_unknown_conn_is_noop() {
        let mut pool = IpAllocatorV6::new(NET6);
        pool.release(999);
        assert_eq!(pool.recycled_count(), 0);
        assert_eq!(pool.used_count(), 0);
    }

    #[test]
    fn v6_allocate_for_pubkey_is_sticky_across_reconnect() {
        let mut pool = IpAllocatorV6::new(NET6);
        let pubkey = [0x11u8; 32];
        let first = pool
            .allocate_for_pubkey(1, pubkey)
            .expect("first sticky allocate");
        pool.release(1);
        let second = pool
            .allocate_for_pubkey(2, pubkey)
            .expect("sticky allocate post-release");
        assert_eq!(
            first, second,
            "same pubkey must land on the same interface ID across reconnects"
        );
    }

    #[test]
    fn v6_allocate_for_pubkey_distinct_pubkeys_get_distinct_addresses() {
        let mut pool = IpAllocatorV6::new(NET6);
        let a = pool.allocate_for_pubkey(1, [0x11; 32]).expect("pubkey A");
        let b = pool.allocate_for_pubkey(2, [0x22; 32]).expect("pubkey B");
        assert_ne!(a, b, "distinct pubkeys get distinct addresses");
        assert_eq!(pool.used_count(), 2);
    }

    #[test]
    fn v6_another_key_never_gets_a_released_offset_its_owner_comes_back_to() {
        let mut pool = IpAllocatorV6::new(NET6);
        let pubkey_a = [0xAA; 32];
        let pubkey_b = [0xBB; 32];
        let a_first = pool.allocate_for_pubkey(1, pubkey_a).expect("A first");
        pool.release(1);
        assert_eq!(pool.recycled_count(), 1, "kept for A");
        let b_first = pool.allocate_for_pubkey(2, pubkey_b).expect("B");
        assert_ne!(a_first, b_first, "B never gets A's resting offset");
        assert_eq!(
            pool.allocate_for_pubkey(3, pubkey_a).expect("A back"),
            a_first,
            "A reconnecting gets its offset back"
        );
    }

    #[test]
    fn v6_bindings_are_bounded_and_a_dropped_offset_is_never_reissued() {
        let mut pool = IpAllocatorV6::with_seed(NET6, 11);
        let mut first = Vec::new();
        for i in 0..(MAX_V6_BINDINGS as u64 + 100) {
            let mut pk = [0u8; 32];
            pk[..8].copy_from_slice(&i.to_le_bytes());
            let addr = pool.allocate_for_pubkey(i, pk).expect("allocate");
            if i < 100 {
                first.push(addr);
            }
            pool.release(i);
        }
        assert!(pool.sticky_count() <= MAX_V6_BINDINGS);
        assert!(pool.recycled_count() <= MAX_V6_BINDINGS);
        for conn in 0..1_000 {
            let got = pool.allocate(1_000_000 + conn).expect("fresh");
            assert!(!first.contains(&got), "an old offset came back");
        }
    }

    // ---- Per-session placement intents (two-live-sessions collision) ----

    #[test]
    fn session_intent_derives_from_the_wire_hint() {
        assert_eq!(SessionIntent::from_prefer_ipv4(None), SessionIntent::Legacy);
        assert_eq!(
            SessionIntent::from_prefer_ipv4(Some([0, 0, 0, 0])),
            SessionIntent::Fresh
        );
        assert_eq!(
            SessionIntent::from_prefer_ipv4(Some([10, 66, 0, 7])),
            SessionIntent::Join(Ipv4Addr::new(10, 66, 0, 7))
        );
    }

    #[test]
    fn fresh_intent_never_shares_an_ip_a_live_session_of_the_same_key_holds() {
        // THE two-live-sessions hole: an independent second session of one
        // wallet declared Fresh must get its OWN inner IP, never be
        // co-housed on the incumbent's (downlink routes key on the IP).
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0x5A; 32];
        let incumbent = pool.allocate_for_pubkey(1, pubkey).expect("session 1");
        let second = pool
            .allocate_for_pubkey_with_intent(2, pubkey, SessionIntent::Fresh)
            .expect("session 2");
        assert_ne!(
            second, incumbent,
            "a Fresh session must never share the incumbent's live IP"
        );
        assert_eq!(pool.used_count(), 2);
    }

    #[test]
    fn fresh_intent_grants_the_sticky_ip_when_it_is_free() {
        // Single-session sticky UX unchanged: no live holder, the wallet's
        // previous address is served.
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0x5A; 32];
        let first = pool.allocate_for_pubkey(1, pubkey).expect("session 1");
        pool.release(1);
        let reconnect = pool
            .allocate_for_pubkey_with_intent(2, pubkey, SessionIntent::Fresh)
            .expect("reconnect");
        assert_eq!(reconnect, first, "sticky reconnect must keep its address");
    }

    #[test]
    fn fresh_intent_leaves_the_sticky_binding_with_the_incumbent_session() {
        // If the session-fresh allocation moved the wallet's sticky binding,
        // a later hint-less reconnect would land ON TOP of the new session
        // and recreate the collision. The binding must stay with the
        // incumbent's address.
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0x5A; 32];
        let incumbent = pool.allocate_for_pubkey(1, pubkey).expect("session 1");
        let second = pool
            .allocate_for_pubkey_with_intent(2, pubkey, SessionIntent::Fresh)
            .expect("session 2");
        pool.release(1);
        let legacy_reconnect = pool.allocate_for_pubkey(3, pubkey).expect("reconnect");
        assert_eq!(
            legacy_reconnect, incumbent,
            "the sticky binding must stay with the incumbent session's address"
        );
        assert_ne!(legacy_reconnect, second);
    }

    #[test]
    fn join_intent_shares_the_target_ip_held_by_the_same_key() {
        // Bonded secondary / overlap reconnect: joining the session that
        // holds the target address.
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0x5A; 32];
        let primary = pool.allocate_for_pubkey(1, pubkey).expect("primary");
        let secondary = pool
            .allocate_for_pubkey_with_intent(2, pubkey, SessionIntent::Join(primary))
            .expect("secondary");
        assert_eq!(secondary, primary, "a bond join shares the session IP");
        assert_eq!(pool.conns_holding(primary).len(), 2);
    }

    #[test]
    fn join_intent_targets_the_named_session_not_the_sticky_binding() {
        // Two live sessions of one wallet: a secondary joining session 2
        // must land on session 2's IP even though the sticky binding points
        // at session 1.
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0x5A; 32];
        let s1 = pool.allocate_for_pubkey(1, pubkey).expect("session 1");
        let s2 = pool
            .allocate_for_pubkey_with_intent(2, pubkey, SessionIntent::Fresh)
            .expect("session 2");
        let joined = pool
            .allocate_for_pubkey_with_intent(3, pubkey, SessionIntent::Join(s2))
            .expect("session 2 secondary");
        assert_eq!(joined, s2, "the join must target the NAMED session's IP");
        assert_ne!(joined, s1);
    }

    #[test]
    fn join_intent_never_grants_an_ip_held_by_another_key() {
        // Anti-hijack: a hint names an address, it never authorizes one.
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let victim = pool.allocate_for_pubkey(1, [0xAA; 32]).expect("victim");
        let attacker = pool
            .allocate_for_pubkey_with_intent(2, [0xBB; 32], SessionIntent::Join(victim))
            .expect("attacker still gets an address");
        assert_ne!(
            attacker, victim,
            "a join hint must never land on another identity's address"
        );
    }

    #[test]
    fn join_intent_recovers_the_sticky_ip_after_a_clean_close() {
        // Client-remembered reconnect: the session's previous IP is free
        // and still sticky-bound to this wallet, so the join recovers it.
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0x5A; 32];
        let first = pool.allocate_for_pubkey(1, pubkey).expect("session 1");
        pool.release(1);
        let reconnect = pool
            .allocate_for_pubkey_with_intent(2, pubkey, SessionIntent::Join(first))
            .expect("reconnect");
        assert_eq!(reconnect, first);
    }

    #[test]
    fn join_intent_with_a_free_unbound_target_falls_back_to_a_fresh_ip() {
        // A free address NOT sticky-bound to this wallet must not be
        // grantable on demand (no targeted squatting of just-departed
        // clients' addresses and their NAT-PMP windows).
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x7777).expect("/24 pool builds");
        let other = pool.allocate_for_pubkey(1, [0xAA; 32]).expect("other");
        pool.release(1);
        // The sticky binding for [0xAA] still points at `other`.
        let requester = pool
            .allocate_for_pubkey_with_intent(2, [0xBB; 32], SessionIntent::Join(other))
            .expect("requester");
        assert_ne!(
            requester, other,
            "a foreign-bound free address must not be joinable"
        );
    }

    #[test]
    fn join_intent_with_a_stale_target_falls_back_to_a_session_fresh_ip() {
        // The join target vanished (exit restart, pool churn): the request
        // degrades to Fresh, i.e. it still never lands on the incumbent's
        // live IP.
        let mut pool = IpAllocator::new(NET, 24, GW).expect("/24 pool builds");
        let pubkey = [0x5A; 32];
        let incumbent = pool.allocate_for_pubkey(1, pubkey).expect("session 1");
        let bogus = Ipv4Addr::new(10, 66, 0, 250);
        let got = pool
            .allocate_for_pubkey_with_intent(2, pubkey, SessionIntent::Join(bogus))
            .expect("fallback");
        assert_ne!(
            got, incumbent,
            "a stale join must degrade to Fresh, not to legacy sharing"
        );
    }

    #[test]
    fn v6_fresh_intent_never_shares_a_live_held_interface_id() {
        let mut pool = IpAllocatorV6::new(NET6);
        let pubkey = [0x5A; 32];
        let incumbent = pool.allocate_for_pubkey(1, pubkey).expect("session 1");
        let second = pool
            .allocate_for_pubkey_with_intent(2, pubkey, SessionIntentV6::Fresh)
            .expect("session 2");
        assert_ne!(
            second, incumbent,
            "a Fresh session must get its own interface ID"
        );
    }

    #[test]
    fn v6_join_intent_shares_the_sibling_connections_interface_id() {
        let mut pool = IpAllocatorV6::new(NET6);
        let pubkey = [0x5A; 32];
        let s1 = pool.allocate_for_pubkey(1, pubkey).expect("session 1");
        let s2 = pool
            .allocate_for_pubkey_with_intent(2, pubkey, SessionIntentV6::Fresh)
            .expect("session 2");
        let joined = pool
            .allocate_for_pubkey_with_intent(3, pubkey, SessionIntentV6::Join(&[2]))
            .expect("session 2 secondary");
        assert_eq!(joined, s2, "the join must share the sibling's offset");
        assert_ne!(joined, s1);
    }

    #[test]
    fn v6_join_intent_ignores_siblings_owned_by_another_key() {
        // Anti-hijack mirror: sibling conn ids come from the v4 decision,
        // but the owner check still guards the share.
        let mut pool = IpAllocatorV6::new(NET6);
        let victim = pool.allocate_for_pubkey(1, [0xAA; 32]).expect("victim");
        let got = pool
            .allocate_for_pubkey_with_intent(2, [0xBB; 32], SessionIntentV6::Join(&[1]))
            .expect("fallback");
        assert_ne!(got, victim, "a foreign sibling must never be joined");
    }

    #[test]
    fn v6_fresh_intent_leaves_the_sticky_binding_with_the_incumbent() {
        let mut pool = IpAllocatorV6::new(NET6);
        let pubkey = [0x5A; 32];
        let incumbent = pool.allocate_for_pubkey(1, pubkey).expect("session 1");
        let second = pool
            .allocate_for_pubkey_with_intent(2, pubkey, SessionIntentV6::Fresh)
            .expect("session 2");
        pool.release(1);
        let legacy_reconnect = pool.allocate_for_pubkey(3, pubkey).expect("reconnect");
        assert_eq!(
            legacy_reconnect, incumbent,
            "the v6 sticky binding must stay with the incumbent session"
        );
        assert_ne!(legacy_reconnect, second);
    }

    /// Random churn of bonded sessions, fresh sessions, joins, anonymous
    /// allocations and releases, checked after every step against a model
    /// that remembers only which connection holds which address. The pool's
    /// per-address bookkeeping must agree with it at every step: who holds an
    /// address, and whether it went back to the free set exactly when its
    /// last holder left.
    #[test]
    fn per_address_holders_follow_the_connections_through_churn() {
        use std::collections::BTreeSet;

        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut pool = IpAllocator::with_seed(net, 28, gw, 7).expect("/28 pool builds");
        let capacity = pool.free_count();
        let mut rng = SplitMix64::new(0xC0FF_EE00);
        let mut model: HashMap<ConnId, Ipv4Addr> = HashMap::new();
        let keys = [[0x11; 32], [0x22; 32], [0x33; 32]];

        for conn in 0..2_000u64 {
            let live: Vec<ConnId> = model.keys().copied().collect();
            match rng.bounded(6) {
                0 | 1 if !live.is_empty() => {
                    let victim = live[rng.bounded(live.len())];
                    pool.release(victim);
                    model.remove(&victim);
                }
                2 => {
                    if let Some(addr) = pool.allocate(conn) {
                        model.insert(conn, addr);
                    }
                }
                choice => {
                    let key = keys[rng.bounded(keys.len())];
                    let intent = match (choice, live.is_empty()) {
                        (3, false) => SessionIntent::Join(model[&live[rng.bounded(live.len())]]),
                        (4, _) => SessionIntent::Fresh,
                        _ => SessionIntent::Legacy,
                    };
                    if let Some(addr) = pool.allocate_for_pubkey_with_intent(conn, key, intent) {
                        model.insert(conn, addr);
                    }
                }
            }

            let mut held: HashMap<Ipv4Addr, BTreeSet<ConnId>> = HashMap::new();
            for (&c, &a) in &model {
                held.entry(a).or_default().insert(c);
            }
            for host in 2..15u8 {
                let addr = Ipv4Addr::new(10, 66, 0, host);
                let holders: BTreeSet<ConnId> = pool.conns_holding(addr).into_iter().collect();
                assert_eq!(
                    holders,
                    held.get(&addr).cloned().unwrap_or_default(),
                    "holders of {addr} diverged at step {conn}"
                );
            }
            assert_eq!(pool.used_count(), model.len(), "step {conn}");
            assert_eq!(
                pool.free_count(),
                capacity - held.len(),
                "an address went back to the free set early or late at step {conn}"
            );
        }
    }

    /// Stands in for the deployer's port forwards: the addresses they still
    /// route inbound traffic to.
    struct Forwards(parking_lot::Mutex<HashSet<Ipv4Addr>>);

    impl Forwards {
        fn naming(addrs: impl IntoIterator<Item = Ipv4Addr>) -> Arc<Self> {
            Arc::new(Self(parking_lot::Mutex::new(addrs.into_iter().collect())))
        }

        fn name(&self, addr: Ipv4Addr) {
            self.0.lock().insert(addr);
        }

        fn end(&self, addr: Ipv4Addr) {
            self.0.lock().remove(&addr);
        }
    }

    impl AddressClaims for Forwards {
        fn is_claimed(&self, addr: Ipv4Addr) -> bool {
            self.0.lock().contains(&addr)
        }
    }

    #[test]
    fn a_new_session_never_draws_an_address_a_forward_still_names() {
        // The owner left, its forward outlives it for the reaper's grace: the
        // address is free again, and whoever the pool draws onto it would
        // receive the owner's inbound traffic.
        let mut pool = IpAllocator::with_seed(NET, 29, GW, 0x29).expect("/29 pool builds");
        let forwards = Forwards::naming([]);
        pool.set_address_claims(forwards.clone());
        let owned = pool
            .allocate_for_pubkey_with_intent(1, [0x01; 32], SessionIntent::Fresh)
            .expect("the owner's session");
        forwards.name(owned);
        pool.release(1);

        for conn in 2..6u64 {
            let got = if conn % 2 == 0 {
                pool.allocate_for_pubkey_with_intent(conn, [conn as u8; 32], SessionIntent::Fresh)
            } else {
                pool.allocate(conn)
            }
            .expect("four other hosts are free");
            assert_ne!(got, owned, "a forwarded address went to another session");
        }
        assert_eq!(
            pool.allocate_for_pubkey_with_intent(9, [0x09; 32], SessionIntent::Fresh),
            None,
            "with only the forwarded address left, the pool is exhausted for everyone else"
        );
    }

    #[test]
    fn the_departed_owner_gets_its_forwarded_address_back_under_its_key() {
        // The forwards are the owner's own: coming back under the same key,
        // whatever its placement hint, it keeps them.
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x2A).expect("/24 pool builds");
        let forwards = Forwards::naming([]);
        pool.set_address_claims(forwards.clone());
        let owner = [0x0A; 32];
        let owned = pool
            .allocate_for_pubkey_with_intent(1, owner, SessionIntent::Fresh)
            .expect("the owner's session");
        forwards.name(owned);
        pool.release(1);

        for (conn, intent) in [
            (2, SessionIntent::Legacy),
            (3, SessionIntent::Fresh),
            (4, SessionIntent::Join(owned)),
        ] {
            let got = pool
                .allocate_for_pubkey_with_intent(conn, owner, intent)
                .expect("the owner reconnects");
            assert_eq!(got, owned, "{intent:?}: the owner must keep its forwards");
            pool.release(conn);
        }
    }

    #[test]
    fn a_second_session_of_a_key_takes_its_forwarded_address_back_by_naming_it() {
        // A wallet runs two sessions; its sticky binding stays with the
        // first. The second one's forwards are still its own when it
        // reconnects naming its address.
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x2C).expect("/24 pool builds");
        let forwards = Forwards::naming([]);
        pool.set_address_claims(forwards.clone());
        let wallet = [0x2C; 32];
        pool.allocate_for_pubkey(1, wallet)
            .expect("the first session");
        let second = pool
            .allocate_for_pubkey_with_intent(2, wallet, SessionIntent::Fresh)
            .expect("the second session");
        forwards.name(second);
        pool.release(2);

        let back = pool
            .allocate_for_pubkey_with_intent(3, wallet, SessionIntent::Join(second))
            .expect("the second session reconnects");
        assert_eq!(back, second, "the second session must keep its forwards");
    }

    #[test]
    fn an_address_given_out_without_a_key_stops_being_its_previous_owners() {
        // A keyless session was drawn onto the address after its previous
        // owner left, and left forwards of its own on it. The previous owner
        // coming back must not inherit them.
        let mut pool = IpAllocator::with_seed(NET, 30, GW, 0x31).expect("/30 pool: one free host");
        let forwards = Forwards::naming([]);
        pool.set_address_claims(forwards.clone());
        let previous_owner = [0x0C; 32];
        let addr = pool
            .allocate_for_pubkey(1, previous_owner)
            .expect("the previous owner's session");
        pool.release(1);
        assert_eq!(pool.allocate(2), Some(addr), "the keyless session");
        forwards.name(addr);
        pool.release(2);

        assert_eq!(
            pool.allocate_for_pubkey(3, previous_owner),
            None,
            "the keyless session's forwards must not reach the previous owner"
        );
    }

    #[test]
    fn the_draw_among_unforwarded_hosts_stays_random() {
        // Keeping forwarded addresses out must not turn the draw into a scan
        // that hands out the same unforwarded host every time.
        let forwarded: HashSet<Ipv4Addr> = (2..12u8).map(|h| Ipv4Addr::new(10, 66, 0, h)).collect();
        let unforwarded: HashSet<Ipv4Addr> =
            (12..31u8).map(|h| Ipv4Addr::new(10, 66, 0, h)).collect();
        let seeds = 500u64;
        let mut drawn: HashMap<Ipv4Addr, u64> = HashMap::new();
        for seed in 0..seeds {
            let mut pool = IpAllocator::with_seed(NET, 27, GW, seed).expect("/27 pool builds");
            pool.set_address_claims(Forwards::naming(forwarded.iter().copied()));
            let got = pool.allocate(1).expect("an unforwarded host");
            assert!(
                !forwarded.contains(&got),
                "seed {seed} drew a forwarded host"
            );
            *drawn.entry(got).or_default() += 1;
        }
        assert_eq!(
            drawn.keys().copied().collect::<HashSet<_>>(),
            unforwarded,
            "every unforwarded host must be drawable"
        );
        // About 26 draws each; a draw that favoured the host after a run of
        // forwarded ones would give it several times that.
        let fair_share = seeds / unforwarded.len() as u64;
        let (host, most) = drawn.iter().max_by_key(|(_, n)| **n).expect("draws");
        assert!(
            *most <= 2 * fair_share,
            "{host} drawn {most} times out of {seeds}: the draw is biased"
        );
    }

    #[test]
    fn addresses_go_back_to_the_draw_once_their_forwards_end() {
        // Skipping a forwarded host moves it within the free set: none may
        // be lost on the way.
        let mut pool = IpAllocator::with_seed(NET, 27, GW, 0x2D).expect("/27 pool builds");
        let capacity = pool.free_count();
        let forwarded: Vec<Ipv4Addr> = (2..12u8).map(|h| Ipv4Addr::new(10, 66, 0, h)).collect();
        let forwards = Forwards::naming(forwarded.iter().copied());
        pool.set_address_claims(forwards.clone());
        let mut handed = HashSet::new();
        let mut conn = 0u64;
        while let Some(addr) = pool.allocate(conn) {
            assert!(handed.insert(addr), "{addr} handed out twice");
            conn += 1;
        }
        assert_eq!(handed.len(), capacity - forwarded.len());

        for addr in &forwarded {
            forwards.end(*addr);
        }
        while let Some(addr) = pool.allocate(conn) {
            assert!(handed.insert(addr), "{addr} handed out twice");
            conn += 1;
        }
        assert_eq!(
            handed.len(),
            capacity,
            "an address whose forward ended must not be lost to the pool"
        );
    }

    // A token session's lease moves to a fresh serial every epoch (the lease
    // refresh), and a reconnecting client presents the current epoch's serial,
    // never the one it was first admitted on. On 2026-10-12 a client that
    // reconnected seven seconds after a clean disconnect was therefore a
    // stranger to the pool: it was drawn another address, and its forwarded
    // port and entitlement stayed held by its own departed address until the
    // orphan reaper ran, 47 s later.

    #[test]
    fn a_session_whose_lease_moved_gets_its_forwarded_address_back_under_the_new_serial() {
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x3A).expect("/24 pool builds");
        let forwards = Forwards::naming([]);
        pool.set_address_claims(forwards.clone());
        let admitted_on = [0x15; 32];
        let refreshed_onto = [0x17; 32];
        let owned = pool
            .allocate_for_pubkey_with_intent(1, admitted_on, SessionIntent::Fresh)
            .expect("the session");
        forwards.name(owned);
        pool.transfer_owner(admitted_on, refreshed_onto);
        pool.release(1);

        let back = pool
            .allocate_for_pubkey_with_intent(2, refreshed_onto, SessionIntent::Join(owned))
            .expect("the client reconnects");
        assert_eq!(
            back, owned,
            "the reconnect must keep its address and its forwards"
        );
    }

    #[test]
    fn the_serial_a_session_left_behind_no_longer_claims_its_address() {
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x3B).expect("/24 pool builds");
        let forwards = Forwards::naming([]);
        pool.set_address_claims(forwards.clone());
        let owned = pool
            .allocate_for_pubkey_with_intent(1, [0x15; 32], SessionIntent::Fresh)
            .expect("the session");
        forwards.name(owned);
        pool.transfer_owner([0x15; 32], [0x17; 32]);
        pool.release(1);

        let other = pool
            .allocate_for_pubkey_with_intent(2, [0x15; 32], SessionIntent::Join(owned))
            .expect("a session on the old serial");
        assert_ne!(other, owned, "a spent serial must not take the forwards");
    }

    #[test]
    fn a_leg_presenting_the_new_serial_joins_the_live_session_it_refreshed() {
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x3C).expect("/24 pool builds");
        let owned = pool
            .allocate_for_pubkey_with_intent(1, [0x15; 32], SessionIntent::Fresh)
            .expect("the primary");
        pool.transfer_owner([0x15; 32], [0x17; 32]);

        let leg = pool
            .allocate_for_pubkey_with_intent(2, [0x17; 32], SessionIntent::Join(owned))
            .expect("a redialed leg");
        assert_eq!(
            leg, owned,
            "a bonded leg must land on its session's address"
        );
    }

    #[test]
    fn a_hintless_reconnect_under_the_new_serial_lands_on_its_sticky_address() {
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x3D).expect("/24 pool builds");
        let owned = pool
            .allocate_for_pubkey(1, [0x15; 32])
            .expect("the session");
        pool.transfer_owner([0x15; 32], [0x17; 32]);
        pool.release(1);

        assert_eq!(pool.allocate_for_pubkey(2, [0x17; 32]), Some(owned));
    }

    #[test]
    fn transferring_a_key_the_pool_never_saw_changes_nothing() {
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x3E).expect("/24 pool builds");
        let owned = pool
            .allocate_for_pubkey(1, [0x15; 32])
            .expect("the session");
        pool.transfer_owner([0x99; 32], [0x98; 32]);
        pool.release(1);

        assert_eq!(pool.allocate_for_pubkey(2, [0x15; 32]), Some(owned));
        assert_eq!(pool.sticky_count(), 1);
    }

    #[test]
    fn a_v6_session_whose_lease_moved_is_joined_under_the_new_serial() {
        // The session stays live: a released offset would come back from the
        // recycle set whatever the key, which would prove nothing.
        let mut pool = IpAllocatorV6::with_seed(NET6, 0x3F);
        let owned = pool
            .allocate_for_pubkey(1, [0x15; 32])
            .expect("the session");
        pool.transfer_owner([0x15; 32], [0x17; 32]);

        assert_eq!(
            pool.allocate_for_pubkey(2, [0x17; 32]),
            Some(owned),
            "a leg under the new serial shares the session's interface ID"
        );
        assert_ne!(
            pool.allocate_for_pubkey(3, [0x15; 32]),
            Some(owned),
            "the serial the lease left no longer owns it"
        );
    }

    #[test]
    fn a_second_sessions_forwarded_address_follows_its_lease_too() {
        // The claim on an address that is not the key's sticky one rides
        // `last_holder`, not the sticky map.
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x40).expect("/24 pool builds");
        let forwards = Forwards::naming([]);
        pool.set_address_claims(forwards.clone());
        let key = [0x15; 32];
        pool.allocate_for_pubkey(1, key).expect("the first session");
        let second = pool
            .allocate_for_pubkey_with_intent(2, key, SessionIntent::Fresh)
            .expect("the second session");
        forwards.name(second);
        pool.release(2);
        pool.transfer_owner(key, [0x17; 32]);

        let back = pool
            .allocate_for_pubkey_with_intent(3, [0x17; 32], SessionIntent::Join(second))
            .expect("the second session reconnects");
        assert_eq!(back, second);
    }

    #[test]
    fn a_new_serial_that_was_bound_elsewhere_is_rebound_to_the_live_session() {
        // `to` is the serial a live session's lease just moved onto, so its
        // own stale binding (from a session that ended earlier) gives way.
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 0x41).expect("/24 pool builds");
        let stale = pool
            .allocate_for_pubkey(1, [0x17; 32])
            .expect("an earlier session");
        pool.release(1);
        let live = pool
            .allocate_for_pubkey(2, [0x15; 32])
            .expect("the live session");
        assert_ne!(stale, live);
        pool.transfer_owner([0x15; 32], [0x17; 32]);
        pool.release(2);

        assert_eq!(pool.allocate_for_pubkey(3, [0x17; 32]), Some(live));
    }

    #[test]
    fn a_new_key_gets_the_address_released_longest_ago() {
        // A /29 has five hosts. Hold them all, release three in turn: with no
        // host free for the reuse age, the next key gets the oldest release.
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut pool = IpAllocator::with_seed(net, 29, gw, 7).expect("/29 pool");
        pool.set_reuse_age(Duration::from_secs(3600));
        let held: Vec<Ipv4Addr> = (1..=5)
            .map(|c| pool.allocate_for_pubkey(c, [c as u8; 32]).expect("host"))
            .collect();
        for conn in [3, 1, 4] {
            pool.release(conn);
            std::thread::sleep(Duration::from_millis(5));
        }
        let next = pool.allocate_for_pubkey(9, [9; 32]).expect("never refused");
        assert_eq!(next, held[2], "the first released, conn 3's address");
        assert!(pool.last_draw_age().expect("age") >= Duration::from_millis(10));
    }

    #[test]
    fn a_session_is_never_refused_while_an_address_is_free() {
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut pool = IpAllocator::with_seed(net, 30, gw, 7).expect("/30 pool");
        pool.set_reuse_age(Duration::from_secs(3600));
        let first = pool.allocate_for_pubkey(1, [1; 32]).expect("first");
        pool.release(1);
        assert_eq!(
            pool.allocate_for_pubkey(2, [2; 32]),
            Some(first),
            "the only free host goes to the new key, however young"
        );
        assert_eq!(pool.young_draws(), 1, "and the young draw is counted");
    }

    struct Renews;

    impl AddressRenewal for Renews {
        fn renew(&self, _addr: Ipv4Addr) -> RenewalFuture {
            Box::pin(async { true })
        }
    }

    /// A /30 pool with renewal, whose one host a first key held and left.
    fn one_host_left_by_key_one() -> (IpAllocator, Ipv4Addr) {
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut pool = IpAllocator::with_seed(net, 30, gw, 7).expect("/30 pool");
        pool.set_reuse_age(Duration::from_secs(3600));
        pool.set_address_renewal(Arc::new(Renews));
        let first = pool.allocate_for_pubkey(1, [1; 32]).expect("first");
        assert!(
            pool.renewal_step(first).is_none(),
            "a never-held host carries no flow of this process"
        );
        pool.release(1);
        (pool, first)
    }

    #[test]
    fn a_key_taking_back_its_address_after_another_holder_owes_a_renewal() {
        let (mut pool, first) = one_host_left_by_key_one();
        assert_eq!(pool.allocate(2), Some(first), "a keyless session draws it");
        assert!(runs(&mut pool, first));
        pool.renewal_done(first, true);
        pool.release(2);
        assert_eq!(
            pool.allocate_for_pubkey(3, [1; 32]),
            Some(first),
            "the first key's sticky binding takes it back"
        );
        assert!(
            runs(&mut pool, first),
            "the keyless session's flows still run on it"
        );
    }

    /// Whether the setup asking now runs the renewal; the step is dropped,
    /// as a dropped setup would.
    fn runs(pool: &mut IpAllocator, addr: Ipv4Addr) -> bool {
        matches!(pool.renewal_step(addr), Some(RenewalStep::Run(..)))
    }

    #[test]
    fn a_young_draw_owes_a_renewal_and_counts_only_when_the_renewal_fails() {
        let (mut pool, first) = one_host_left_by_key_one();
        assert_eq!(pool.allocate_for_pubkey(2, [2; 32]), Some(first));
        let run = pool.renewal_step(first);
        assert!(
            matches!(run, Some(RenewalStep::Run(..))),
            "the new key's first packet waits for it"
        );
        assert!(
            matches!(pool.renewal_step(first), Some(RenewalStep::Wait(_))),
            "a sibling setup waits for the renewal in flight"
        );
        assert_eq!(
            pool.young_draws(),
            0,
            "not exposed before the renewal answers"
        );
        pool.renewal_done(first, true);
        assert_eq!((pool.young_draws(), pool.renewed_draws()), (0, 1));
        assert!(pool.renewal_step(first).is_none(), "paid");

        pool.release(2);
        assert_eq!(pool.allocate_for_pubkey(3, [3; 32]), Some(first));
        assert!(runs(&mut pool, first));
        pool.renewal_done(first, false);
        assert_eq!(
            (pool.young_draws(), pool.renewed_draws()),
            (1, 1),
            "a failed renewal leaves the previous holder's flows: counted and alerted"
        );
        assert!(
            runs(&mut pool, first),
            "and the next setup on the address tries again"
        );
    }

    #[test]
    fn a_renewal_stays_owed_when_the_setup_ends_before_paying_it() {
        let (mut pool, first) = one_host_left_by_key_one();
        assert_eq!(pool.allocate_for_pubkey(2, [2; 32]), Some(first));
        pool.release(2);
        assert_eq!(
            pool.allocate_for_pubkey(3, [2; 32]),
            Some(first),
            "the key takes its address back"
        );
        assert!(
            runs(&mut pool, first),
            "key one's flows still run on it: whatever path hands the address out pays"
        );
    }

    #[test]
    fn a_dropped_renewal_is_run_again_by_the_next_setup() {
        let (mut pool, first) = one_host_left_by_key_one();
        assert_eq!(pool.allocate_for_pubkey(2, [2; 32]), Some(first));
        drop(pool.renewal_step(first));
        assert!(
            runs(&mut pool, first),
            "nobody answers a renewal whose setup was dropped"
        );
    }

    #[test]
    fn the_key_that_left_an_address_gets_it_back_without_a_renewal() {
        let (mut pool, first) = one_host_left_by_key_one();
        assert_eq!(pool.allocate_for_pubkey(5, [1; 32]), Some(first));
        assert!(
            pool.renewal_step(first).is_none(),
            "its own flows keep running"
        );
    }

    #[test]
    fn a_cleaned_host_owes_no_renewal() {
        let (mut pool, first) = one_host_left_by_key_one();
        pool.set_reuse_age(Duration::ZERO);
        assert_eq!(pool.clean_requests(Instant::now()), [first]);
        pool.clean_done(first, true);
        assert_eq!(pool.allocate_for_pubkey(2, [2; 32]), Some(first));
        assert!(
            pool.renewal_step(first).is_none(),
            "its flows are marked dead"
        );
    }

    #[test]
    fn a_cleaning_pays_a_renewal_owed() {
        let (mut pool, first) = one_host_left_by_key_one();
        assert_eq!(pool.allocate_for_pubkey(2, [2; 32]), Some(first));
        pool.release(2);
        pool.set_reuse_age(Duration::ZERO);
        assert_eq!(pool.clean_requests(Instant::now()), [first]);
        pool.clean_done(first, true);
        assert_eq!(pool.allocate_for_pubkey(3, [2; 32]), Some(first));
        assert!(
            pool.renewal_step(first).is_none(),
            "every flow of the address is marked dead"
        );
    }

    /// Answers `renews` once `open` is notified, counting its calls.
    struct Gated {
        open: Arc<tokio::sync::Notify>,
        calls: std::sync::atomic::AtomicUsize,
        renews: bool,
    }

    impl AddressRenewal for Gated {
        fn renew(&self, _addr: Ipv4Addr) -> RenewalFuture {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let open = Arc::clone(&self.open);
            let renews = self.renews;
            Box::pin(async move {
                open.notified().await;
                renews
            })
        }
    }

    fn gated_young_draw() -> (Arc<parking_lot::Mutex<IpAllocator>>, Ipv4Addr, Arc<Gated>) {
        gated_young_draw_answering(true)
    }

    fn gated_young_draw_answering(
        renews: bool,
    ) -> (Arc<parking_lot::Mutex<IpAllocator>>, Ipv4Addr, Arc<Gated>) {
        let (mut pool, first) = one_host_left_by_key_one();
        let gate = Arc::new(Gated {
            open: Arc::new(tokio::sync::Notify::new()),
            calls: std::sync::atomic::AtomicUsize::new(0),
            renews,
        });
        pool.set_address_renewal(gate.clone());
        assert_eq!(pool.allocate_for_pubkey(2, [2; 32]), Some(first));
        (Arc::new(parking_lot::Mutex::new(pool)), first, gate)
    }

    #[tokio::test]
    async fn a_sibling_setup_routes_only_once_the_renewal_in_flight_answered() {
        let (pool, addr, gate) = gated_young_draw();
        let first = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { renew_before_routing(&pool, addr).await }
        });
        tokio::task::yield_now().await;
        let sibling = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { renew_before_routing(&pool, addr).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !sibling.is_finished(),
            "the sibling's route would carry the previous holder's flows"
        );
        gate.open.notify_one();
        assert!(first.await.expect("first"));
        assert!(sibling.await.expect("sibling"));
        assert_eq!(
            gate.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "one renewal for both"
        );
        assert_eq!(pool.lock().renewed_draws(), 1);
    }

    #[tokio::test]
    async fn a_sibling_is_refused_with_the_setup_whose_renewal_failed() {
        let (pool, addr, gate) = gated_young_draw_answering(false);
        let first = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { renew_before_routing(&pool, addr).await }
        });
        tokio::task::yield_now().await;
        let sibling = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { renew_before_routing(&pool, addr).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        gate.open.notify_one();
        assert!(!first.await.expect("first"));
        assert!(
            !sibling.await.expect("sibling"),
            "the address still carries its previous holder's flows"
        );
        assert_eq!(gate.calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_sibling_runs_the_renewal_itself_when_the_first_setup_is_dropped() {
        let (pool, addr, gate) = gated_young_draw();
        let first = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { renew_before_routing(&pool, addr).await }
        });
        tokio::task::yield_now().await;
        let sibling = tokio::spawn({
            let pool = Arc::clone(&pool);
            async move { renew_before_routing(&pool, addr).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        first.abort();
        tokio::time::sleep(Duration::from_millis(50)).await;
        gate.open.notify_one();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), sibling)
                .await
                .expect("the sibling is not left waiting")
                .expect("sibling")
        );
        assert_eq!(gate.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
        assert!(pool.lock().renewal_step(addr).is_none(), "paid");
    }

    #[test]
    fn a_key_cycling_fresh_sessions_cannot_make_another_key_fail() {
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut pool = IpAllocator::with_seed(net, 28, gw, 7).expect("/28 pool");
        pool.set_reuse_age(Duration::from_secs(3600));
        let churner = [7u8; 32];
        for conn in 0..1_000u64 {
            pool.allocate_for_pubkey_with_intent(conn, churner, SessionIntent::Fresh)
                .expect("the churner is served too");
            pool.release(conn);
        }
        assert!(
            pool.allocate_for_pubkey(5_000, [8; 32]).is_some(),
            "another key is served"
        );
    }

    #[test]
    fn an_address_free_for_the_reuse_age_is_drawn_before_a_younger_one() {
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut pool = IpAllocator::with_seed(net, 29, gw, 3).expect("/29 pool");
        pool.set_reuse_age(Duration::from_millis(50));
        let held: Vec<Ipv4Addr> = (1..=5)
            .map(|c| pool.allocate_for_pubkey(c, [c as u8; 32]).expect("host"))
            .collect();
        pool.release(2);
        std::thread::sleep(Duration::from_millis(60));
        pool.release(4);
        for round in 0..20u64 {
            let got = pool
                .allocate_for_pubkey(100 + round, [100 + round as u8; 32])
                .expect("host");
            assert_eq!(got, held[1], "the aged host, never the fresh release");
            pool.release(100 + round);
            std::thread::sleep(Duration::from_millis(60));
            // Keep conn 4's address the young one.
            let back = pool.allocate_for_pubkey(4, [4; 32]).expect("own");
            assert_eq!(back, held[3]);
            pool.release(4);
        }
    }

    #[test]
    fn after_a_start_every_draw_is_random_and_none_is_young() {
        // Nothing held since the start: every host has rested, the draw is
        // random (not the free list's order), and no draw counts as young.
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut firsts = HashSet::new();
        for seed in 0..20u64 {
            let mut pool = IpAllocator::with_seed(net, 24, gw, seed).expect("/24 pool");
            pool.set_reuse_age(Duration::from_secs(8_100));
            firsts.insert(pool.allocate_for_pubkey(1, [1; 32]).expect("host"));
            assert_eq!(pool.young_draws(), 0);
            assert_eq!(
                pool.last_draw_age(),
                None,
                "a never-held host is not an age"
            );
        }
        assert!(firsts.len() > 5, "the draw is random: {firsts:?}");
    }

    #[test]
    fn among_cleaned_hosts_the_draw_is_random_not_the_oldest() {
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut firsts = HashSet::new();
        for seed in 0..20u64 {
            let mut pool = IpAllocator::with_seed(net, 29, gw, seed).expect("/29 pool");
            pool.set_reuse_age(Duration::from_millis(20));
            for conn in 1..=5u64 {
                pool.allocate_for_pubkey(conn, [conn as u8; 32])
                    .expect("host");
            }
            for conn in 1..=5u64 {
                pool.release(conn);
            }
            std::thread::sleep(Duration::from_millis(30));
            for addr in pool.clean_requests(Instant::now()) {
                pool.clean_done(addr, true);
            }
            firsts.insert(pool.allocate_for_pubkey(10, [10; 32]).expect("host"));
            assert_eq!(pool.young_draws(), 0);
        }
        assert!(firsts.len() > 1, "always the same host: {firsts:?}");
    }

    #[test]
    fn a_key_cycling_overlapping_sessions_touches_only_its_own_former_addresses() {
        // One account keeps a session open and cycles a second one: the
        // second always needs another address. It must get back the one it
        // released, never the address another client just left.
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut pool = IpAllocator::with_seed(net, 24, gw, 9).expect("/24 pool");
        pool.set_reuse_age(Duration::from_secs(8_100));
        let harvester = [7u8; 32];
        let first = pool
            .allocate_for_pubkey(1, harvester)
            .expect("first session");
        let mut touched = HashSet::from([first]);
        let mut others = HashSet::new();
        for cycle in 0..200u64 {
            // Another client comes and goes meanwhile.
            let mut victim_key = [0xEE; 32];
            victim_key[..8].copy_from_slice(&cycle.to_le_bytes());
            let victim = pool.allocate_for_pubkey(10_000 + cycle, victim_key);
            others.extend(victim);
            pool.release(10_000 + cycle);
            let conn = 2 + cycle;
            let addr = pool
                .allocate_for_pubkey_with_intent(conn, harvester, SessionIntent::Fresh)
                .expect("second session");
            touched.insert(addr);
            pool.release(conn);
        }
        assert!(
            touched.len() <= 2,
            "the account touched {} addresses with two sessions at once",
            touched.len()
        );
        assert!(
            touched.is_disjoint(&others),
            "it got a departed client's address: {:?}, first {first}",
            touched.intersection(&others).collect::<Vec<_>>()
        );
    }

    #[test]
    fn under_churn_no_draw_is_young_until_every_host_was_held_and_nobody_is_refused() {
        // Section 7 of the bench checklist, which needs hours on a /16: on a
        // /24, throwaway keys come and go past the pool's size while one key
        // cycles a second session and another client keeps connecting.
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut pool = IpAllocator::with_seed(net, 24, gw, 11).expect("/24 pool");
        pool.set_reuse_age(Duration::from_secs(8_100));
        let cycler = [0xC1; 32];
        let kept = pool.allocate_for_pubkey(1, cycler).expect("first session");
        let mut cycled = HashSet::new();
        let mut seen = HashSet::from([kept]);
        let mut young_before = 0;
        for i in 0..2_000u64 {
            let mut key = [0xAB; 32];
            key[..8].copy_from_slice(&i.to_le_bytes());
            let conn = 10_000 + i;
            let addr = pool
                .allocate_for_pubkey(conn, key)
                .expect("a throwaway key is never refused");
            let fresh_host = seen.insert(addr);
            let young = pool.young_draws();
            if fresh_host {
                assert_eq!(young, young_before, "draw {i} took a never-held host");
            } else {
                assert_eq!(young, young_before + 1, "draw {i} reused a young host");
            }
            pool.release(conn);

            let second = 2 + i;
            let own = pool
                .allocate_for_pubkey_with_intent(second, cycler, SessionIntent::Fresh)
                .expect("the cycling key is never refused");
            seen.insert(own);
            cycled.insert(own);
            pool.release(second);

            if i % 10 == 0 {
                let mut visitor = [0xD0; 32];
                visitor[..8].copy_from_slice(&i.to_le_bytes());
                let conn = 1_000_000 + i;
                let addr = pool
                    .allocate_for_pubkey(conn, visitor)
                    .expect("a client connecting every so often is never refused");
                seen.insert(addr);
                pool.release(conn);
            }
            young_before = pool.young_draws();
        }
        assert_eq!(seen.len(), 253, "the churn went past the pool's size");
        assert!(pool.young_draws() > 0, "and the reuse past it is counted");
        assert_eq!(
            cycled.len(),
            1,
            "the cycling key kept its own former address"
        );
    }

    /// A pool of `prefix_len` on 10.66.0.0 whose `n` first draws were held
    /// and released in turn by keys 1..=n, returned with their addresses.
    fn churned(prefix_len: u8, n: u64, age: Duration, seed: u64) -> (IpAllocator, Vec<Ipv4Addr>) {
        let mut pool = IpAllocator::with_seed(NET, prefix_len, GW, seed).expect("pool");
        pool.set_reuse_age(age);
        let held: Vec<Ipv4Addr> = (1..=n)
            .map(|c| pool.allocate_for_pubkey(c, [c as u8; 32]).expect("host"))
            .collect();
        for c in 1..=n {
            pool.release(c);
        }
        (pool, held)
    }

    #[test]
    fn a_new_key_draws_every_never_held_host_before_a_cleaned_one() {
        // A /28 has 13 hosts. Three were held and released, then cleaned;
        // the ten never held go first, the cleaned three after, none young.
        let (mut pool, released) = churned(28, 3, Duration::ZERO, 21);
        let asked = pool.clean_requests(Instant::now());
        assert_eq!(asked.len(), 3, "the three rested releases");
        for addr in asked {
            pool.clean_done(addr, true);
        }
        for i in 0..10u64 {
            let got = pool
                .allocate_for_pubkey(100 + i, [100 + i as u8; 32])
                .expect("host");
            assert!(
                !released.contains(&got),
                "draw {i} took a released host first"
            );
        }
        for i in 10..13u64 {
            let got = pool
                .allocate_for_pubkey(100 + i, [100 + i as u8; 32])
                .expect("host");
            assert!(
                released.contains(&got),
                "draw {i} after the never-held ones"
            );
        }
        assert_eq!(pool.young_draws(), 0);
    }

    #[test]
    fn a_cleaned_host_is_drawn_before_the_release_made_longest_ago_and_the_fallback_is_counted() {
        // A /29 has five hosts, all held once. The oldest release's cleaning
        // failed (the tool could not run), the other's succeeded: a new key
        // gets the cleaned one; the next falls back to the oldest, counted.
        let (mut pool, held) = churned(29, 5, Duration::from_millis(20), 22);
        for c in 1..=5u64 {
            pool.allocate_for_pubkey(c, [c as u8; 32]).expect("back");
        }
        pool.release(1);
        pool.release(2);
        std::thread::sleep(Duration::from_millis(30));
        let asked = pool.clean_requests(Instant::now());
        assert_eq!(asked, [held[0], held[1]], "oldest first");
        pool.clean_done(held[0], false);
        pool.clean_done(held[1], true);
        assert_eq!(pool.allocate_for_pubkey(10, [10; 32]), Some(held[1]));
        assert_eq!(pool.young_draws(), 0, "a cleaned host is no young draw");
        assert_eq!(pool.allocate_for_pubkey(11, [11; 32]), Some(held[0]));
        assert_eq!(pool.young_draws(), 1, "the unclean fallback is counted");
    }

    #[test]
    fn nothing_is_cleaned_while_enough_never_held_hosts_remain() {
        let mut pool = IpAllocator::with_seed(NET, 16, GW, 23).expect("/16 pool");
        let addr = pool.allocate_for_pubkey(1, [1; 32]).expect("host");
        pool.release(1);
        assert!(
            pool.clean_requests(Instant::now()).is_empty(),
            "{addr} asked"
        );
    }

    #[test]
    fn the_pool_asks_to_clean_only_rested_releases_and_at_most_its_reserve() {
        let hour = Duration::from_secs(3600);
        let (mut pool, held) = churned(24, 100, hour, 24);
        let now = Instant::now();
        assert!(pool.clean_requests(now).is_empty(), "within the reuse age");
        let later = now + 2 * hour;
        let asked = pool.clean_requests(later);
        assert_eq!(asked, held[..CLEAN_RESERVE], "the oldest releases first");
        assert!(pool.clean_requests(later).is_empty(), "the reserve is full");
        for &addr in &asked[..10] {
            pool.clean_done(addr, false);
        }
        assert_eq!(
            pool.clean_requests(later).len(),
            10,
            "failed cleanings are asked again"
        );
        assert_eq!(pool.clean_reserve(), (0, CLEAN_RESERVE));
    }

    #[test]
    fn a_host_being_cleaned_goes_to_no_one_while_another_is_free() {
        let (mut pool, held) = churned(29, 5, Duration::ZERO, 25);
        for c in 1..=5u64 {
            pool.allocate_for_pubkey(c, [c as u8; 32]).expect("back");
        }
        pool.release(1);
        pool.release(2);
        let asked = pool.clean_requests(Instant::now());
        assert_eq!(asked, [held[0], held[1]]);
        pool.clean_done(held[1], false);
        assert_eq!(
            pool.allocate_for_pubkey(1, [1; 32]),
            Some(held[1]),
            "not even its last key gets the host being cleaned"
        );
        assert_eq!(
            pool.allocate_for_pubkey(10, [10; 32]),
            Some(held[0]),
            "with nothing else free the session is still served"
        );
    }

    #[test]
    fn a_cleaning_answer_that_comes_after_the_address_was_held_again_cleans_nothing() {
        // The only free host is being cleaned; a session gets it anyway (the
        // pool never refuses), leaves, and only then the cleaning answers.
        // That release's flows were never cleaned: the next draw is counted.
        let (mut pool, held) = churned(29, 5, Duration::ZERO, 30);
        for c in 1..=5u64 {
            pool.allocate_for_pubkey(c, [c as u8; 32]).expect("back");
        }
        pool.release(1);
        assert_eq!(pool.clean_requests(Instant::now()), [held[0]]);
        assert_eq!(pool.allocate_for_pubkey(10, [10; 32]), Some(held[0]));
        pool.release(10);
        pool.clean_done(held[0], true);
        let young = pool.young_draws();
        assert_eq!(pool.allocate_for_pubkey(11, [11; 32]), Some(held[0]));
        assert_eq!(
            pool.young_draws(),
            young + 1,
            "an uncleaned release, counted"
        );
    }

    #[test]
    fn a_returning_key_gets_its_own_address_and_nothing_asks_to_clean_it_within_the_reuse_age() {
        let hour = Duration::from_secs(3600);
        let (mut pool, held) = churned(24, 1, hour, 26);
        let almost = Instant::now() + hour - Duration::from_secs(60);
        assert!(pool.clean_requests(almost).is_empty());
        assert_eq!(pool.allocate_for_pubkey(2, [1; 32]), Some(held[0]));
    }

    #[test]
    fn a_pool_awaiting_its_start_deletion_hands_out_no_address() {
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 27).expect("pool");
        pool.hold_until_start_deletion();
        assert_eq!(pool.allocate(1), None);
        assert_eq!(pool.allocate_for_pubkey(2, [2; 32]), None);
        pool.start_deletion_done(true);
        assert!(pool.allocate_for_pubkey(2, [2; 32]).is_some());
        assert_eq!(pool.young_draws(), 0);
    }

    #[test]
    fn after_a_failed_start_deletion_every_draw_is_counted() {
        let mut pool = IpAllocator::with_seed(NET, 24, GW, 28).expect("pool");
        pool.set_reuse_age(Duration::from_secs(8_100));
        pool.hold_until_start_deletion();
        pool.start_deletion_done(false);
        for c in 1..=5u64 {
            pool.allocate_for_pubkey(c, [c as u8; 32])
                .expect("never refused");
        }
        assert_eq!(pool.young_draws(), 5);
    }

    #[test]
    fn the_last_holder_of_an_address_is_forgotten_once_it_rested() {
        let age = Duration::from_millis(20);
        let (mut pool, _) = churned(24, 3, age, 29);
        let keyless = pool.allocate(50).expect("a keyless session");
        pool.release(50);
        assert_eq!(pool.last_holders(), 4, "{keyless}");
        std::thread::sleep(Duration::from_millis(30));
        pool.prune(Instant::now());
        assert_eq!(pool.last_holders(), 0);
        assert_eq!(pool.former_keys(), 0);
    }

    #[test]
    fn a_key_rotation_moves_its_former_addresses_and_leaves_no_list_behind() {
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut pool = IpAllocator::with_seed(net, 24, gw, 3).expect("/24 pool");
        pool.set_reuse_age(Duration::from_secs(8_100));
        let (old, new) = ([1u8; 32], [2u8; 32]);
        pool.allocate_for_pubkey(1, old).expect("first");
        let second = pool
            .allocate_for_pubkey_with_intent(2, old, SessionIntent::Fresh)
            .expect("second");
        pool.release(2);
        for epoch in 0..50u8 {
            let (from, to) = if epoch == 0 {
                (old, new)
            } else {
                ([epoch + 1; 32], [epoch + 2; 32])
            };
            pool.transfer_owner(from, to);
        }
        assert_eq!(pool.former_keys(), 1, "one list, under the current key");
        let current = [51u8; 32];
        assert_eq!(
            pool.allocate_for_pubkey_with_intent(3, current, SessionIntent::Fresh),
            Some(second),
            "the current key gets its own former address back"
        );
        assert_eq!(pool.former_keys(), 0);
    }

    #[test]
    fn which_key_released_an_address_is_forgotten_once_it_rested() {
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut pool = IpAllocator::with_seed(net, 24, gw, 3).expect("/24 pool");
        pool.set_reuse_age(Duration::from_millis(20));
        pool.allocate_for_pubkey(1, [1; 32]).expect("first");
        pool.release(1);
        assert_eq!(pool.former_keys(), 1);
        std::thread::sleep(Duration::from_millis(30));
        pool.allocate_for_pubkey(2, [2; 32]).expect("other");
        pool.release(2);
        assert_eq!(
            pool.former_keys(),
            1,
            "the first key's entry went, the second's is fresh"
        );
    }

    #[test]
    fn without_a_start_deletion_no_address_is_rested_and_the_draw_stays_random() {
        let net = Ipv4Addr::new(10, 66, 0, 0);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        let mut firsts = HashSet::new();
        for seed in 0..20u64 {
            let mut pool = IpAllocator::with_seed(net, 24, gw, seed).expect("/24 pool");
            pool.set_reuse_age(Duration::from_secs(8_100));
            pool.assume_start_flows_remain();
            firsts.insert(pool.allocate_for_pubkey(1, [1; 32]).expect("never refused"));
            assert_eq!(pool.young_draws(), 1, "honest: the address had not rested");
        }
        assert!(
            firsts.len() > 5,
            "random, not the free list's order: {firsts:?}"
        );
    }
}
