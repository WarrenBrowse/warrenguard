//! Bonded multi-connection session for the multi-hop client.
//!
//! A single QUIC connection is bottlenecked by the per-flow bandwidth
//! share of the client↔relay path (cross-AS peering commonly caps one
//! flow well below line rate while N parallel flows fill the link).
//! [`MultiHopBundle`] bonds N independent [`MultiHopClient`] sessions,
//! all authenticated with the same identity so the exit's sticky
//! allocator assigns them the SAME inner tunnel IP:
//!
//! - **Uplink**: each packet is pinned to one session by 5-tuple flow
//!   hash ([`warrenguard_transport_core::flow_hash_5tuple`], the exact function the
//!   exit dispatchers use), with an atomic round-robin fallback for
//!   non-TCP/UDP packets. Per-flow ordering is preserved; N flows spread
//!   across N connections.
//! - **Downlink**: one reader task per session HPKE-opens its frames
//!   and feeds a single merged channel, so the consumer keeps the
//!   exact `recv().await` shape it had against a lone client (and the
//!   per-session decode work spreads across runtime workers).
//!
//! With `n = 1` the bundle is a transparent wrapper: same dial, same
//! errors, no extra copies on the uplink path.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use parking_lot::{Mutex as PlMutex, RwLock};

use quinn::Connection;
use tokio::sync::{mpsc, watch};
use warrenguard_multihop::{ExitId, MULTIHOP_FRAME_MAX_OVERHEAD, RejectionReason};

use crate::drain_policy::ExitDrainAdvisory;
use crate::multihop::{MultiHopClient, MultiHopError, RebindError, RebindPolicy};

/// Hard cap on bonded connections per session, matching the `n_connections`
/// operating range; the exit-side router slot cap (16)
/// leaves headroom for the reconnect-overlap window on top of this.
pub const MAX_BONDED_CONNECTIONS: usize = 8;

/// Bound on the merged downlink channel, in packets (~3 MiB at the
/// 1452-byte tunnel MTU). Full ⇒ the per-session readers backpressure
/// into Quinn's own receive queue; nothing is dropped here.
const MERGED_DOWNLINK_BOUND: usize = 2048;

/// A predecessor's downlink delivered through its successor, from
/// [`MultiHopBundle::take_over_downlink`].
#[derive(Debug)]
pub struct DownlinkHandover {
    delivered: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl DownlinkHandover {
    /// Lets the hand-over deliver what the predecessor received before its
    /// sessions ended, for at most `bound`, stops it, and returns how many
    /// packets it delivered.
    pub async fn finish(mut self, bound: std::time::Duration) -> u64 {
        let _ = tokio::time::timeout(bound, &mut self.task).await;
        self.task.abort();
        self.delivered.load(Ordering::Relaxed)
    }
}

/// Uplink packets between two refreshes of the cached [`RoutingPlan`].
///
/// The plan reads every leg's `max_datagram_size`, which locks each Quinn
/// connection, so recomputing it per packet would put eight lock round-trips
/// on the hottest path in the engine. Quinn moves a path MTU on the scale of
/// its DPLPMTUD timers (seconds to minutes), never per packet, so a bounded
/// staleness of this many packets costs at most that many drops on a leg that
/// has just collapsed, each of which is still counted and reflected as PTB.
/// Counted in packets rather than elapsed time so an idle tunnel, which has
/// nothing to black-hole, never pays for a refresh.
const ROUTING_PLAN_REFRESH_PACKETS: u64 = 256;

/// Which legs may carry user traffic, and which one a given packet goes to.
///
/// The whole bond-level MTU policy, kept pure and free of I/O so it is
/// exhaustively unit-testable: [`MultiHopBundle`] only samples the live
/// per-leg budgets and caches the result.
///
/// Two rules, each bought by the 2026-08-10 incident where one of eight legs
/// fell to Quinn's 1200-byte base MTU under congestion loss:
///
/// - **Quarantine.** A leg strictly worse than the best one AND under
///   [`QUIC_SAFE_INNER_MTU`] carries nothing and sets nothing. Without this,
///   the bond published the `min` across its legs, so one collapsed leg
///   dictated an inner MTU below the floor for all eight and inner QUIC could
///   not be established at all. The best leg is never quarantined, so the
///   usable set is never empty and a session legitimately under the floor on
///   every leg (the TLS-over-TCP carrier) keeps all of them.
/// - **Size-aware routing.** A packet too large for its flow-pinned leg moves
///   to a leg that can carry it instead of being dropped while healthy legs
///   sit idle.
///
/// And one bought by the legs an exit silently stopped serving: a leg whose
/// path-health probes both came back empty carries no user traffic until a
/// later sweep hears it again. Its QUIC layer acknowledges every datagram
/// while the exit may discard each one, so without this every flow hashed
/// onto it black-holes. When every usable leg is silent the rule steps
/// aside: there is nowhere better to send, and the bond-level verdict owns
/// that case.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RoutingPlan {
    /// Inner budget per leg, indexed by leg, quarantined legs included.
    budgets: Vec<usize>,
    /// Legs allowed to carry user traffic, ascending.
    usable: Vec<usize>,
    /// Budget published to the MSS clamp and the PTB reflection: the
    /// smallest among the legs the MTU rules keep, whatever the probes say.
    published: usize,
}

impl RoutingPlan {
    fn from_budgets(budgets: Vec<usize>, unresponsive: &[usize]) -> Self {
        let Some(best) = budgets.iter().copied().max() else {
            return Self {
                budgets,
                usable: Vec::new(),
                published: usize::from(warrenguard_config::TUNNEL_MIN_MTU)
                    - MULTIHOP_FRAME_MAX_OVERHEAD,
            };
        };
        let usable: Vec<usize> = budgets
            .iter()
            .enumerate()
            .filter(|&(_, &b)| {
                // `b < best` keeps at least the best leg, so a uniformly
                // sub-floor path is never left with nothing to send on.
                !(b < best && b < warrenguard_transport_core::QUIC_SAFE_INNER_MTU)
            })
            .map(|(i, _)| i)
            .collect();
        // The published budget ignores the probe verdict: a verdict can flip
        // with every sweep, and the MSS clamp and the PTB reflection must not
        // flip with it.
        let published = usable.iter().map(|&i| budgets[i]).min().unwrap_or(
            usize::from(warrenguard_config::TUNNEL_MIN_MTU) - MULTIHOP_FRAME_MAX_OVERHEAD,
        );
        let answering: Vec<usize> = usable
            .iter()
            .copied()
            .filter(|leg| !unresponsive.contains(leg))
            .collect();
        let usable = if answering.is_empty() {
            usable
        } else {
            answering
        };
        Self {
            budgets,
            usable,
            published,
        }
    }

    /// Leg index for a `pkt_len`-byte inner packet: the flow-pinned usable
    /// leg when it fits, else the next usable leg that does, else the widest
    /// usable leg so an unavoidable drop is charged to the best path there is.
    fn route(&self, hash: Option<u64>, rr: usize, pkt_len: usize) -> usize {
        let n = self.usable.len();
        if n == 0 {
            return 0;
        }
        let start = match hash {
            Some(h) => (h as usize) % n,
            None => rr % n,
        };
        let pinned = self.usable[start];
        if self.budgets[pinned] >= pkt_len {
            return pinned;
        }
        (1..n)
            .map(|step| self.usable[(start + step) % n])
            .find(|&leg| self.budgets[leg] >= pkt_len)
            .unwrap_or_else(|| {
                self.usable
                    .iter()
                    .copied()
                    .max_by_key(|&leg| self.budgets[leg])
                    .unwrap_or(pinned)
            })
    }
}

/// N bonded multi-hop sessions behind the API surface of one.
///
/// Constructed by the supervisor once the PRIMARY session is set up;
/// consumers (the supervised pumps) only ever see this type. An
/// unsealed bundle (see [`Self::new_unsealed`]) accepts late-bonded
/// secondaries through [`Self::add_client`] so the extra throughput
/// capacity appears on the already-published handle without a watch
/// re-publish or a datapath gap.
pub struct MultiHopBundle {
    clients: RwLock<Vec<Arc<MultiHopClient>>>,
    rr: AtomicUsize,
    merged_rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    /// Held only while unsealed. Sealing (dropping this last non-reader
    /// sender clone) lets the merged channel close once every reader
    /// ends, so a `recv()` consumer sees the bundle as fully drained.
    /// The SUPERVISOR redial does NOT depend on this: it watches
    /// `closed()` (first fatal reader error), which fires independently
    /// of seal. Sealing exists so a late secondary can still be
    /// attached before it, and so the drained-bundle signal stays
    /// correct.
    merged_tx: PlMutex<Option<mpsc::Sender<Vec<u8>>>>,
    /// The merged channel's way in for a predecessor's downlink during a
    /// swap ([`Self::take_over_downlink`]). Weak, so it never keeps the
    /// channel open past its readers the way `merged_tx` would.
    merged_weak: mpsc::WeakSender<Vec<u8>>,
    /// First session-fatal receive error observed by any reader task.
    /// `closed()` resolves as soon as this is set: ONE dead session
    /// tears the whole bundle down (the supervisor redials all N), so
    /// a degraded bundle never lingers half-alive.
    closed_tx: watch::Sender<Option<quinn::ConnectionError>>,
    reader_tasks: PlMutex<Vec<tokio::task::JoinHandle<()>>>,
    /// Real user packets pumped up/down, maintained by the supervised
    /// pumps (padding, dummies and control frames excluded). See
    /// [`Self::real_traffic_totals`].
    real_tx: AtomicU64,
    real_rx: AtomicU64,
    /// The part of `real_tx` the exit can answer. See
    /// [`Self::answerable_uplink_total`].
    answerable_tx: AtomicU64,
    /// The inner addresses the exit assigned this session, once named.
    source_addresses: OnceLock<(Ipv4Addr, Option<Ipv6Addr>)>,
    /// Path-health reply intercept, installed by the supervisor on every
    /// bundle it publishes. `recv()` consumes matching echo replies so
    /// probe traffic never reaches the TUN nor the real-traffic
    /// counters.
    probe_tap: RwLock<Option<Arc<crate::path_health::ProbeTap>>>,
    /// Route admission intercept, installed by the supervisor when the
    /// session anchors or is a route: `recv()` hands it the anchor acks and
    /// route ends, which never reach the consumer.
    route_tap: RwLock<Option<crate::route_anchor::RouteTap>>,
    /// Lease refresh intercept, installed by the supervisor on a session
    /// admitted on a token: `recv()` hands it the lease refresh acks, which
    /// never reach the consumer.
    lease_tap: RwLock<Option<crate::lease_refresh::LeaseTap>>,
    /// Cached per-leg MTU policy, refreshed every
    /// [`ROUTING_PLAN_REFRESH_PACKETS`] uplink packets and on every bundle
    /// width change. Read on the uplink hot path; never computed there.
    routing: RwLock<RoutingPlan>,
    /// Uplink packets since the last [`Self::refresh_routing_plan`].
    routing_tick: AtomicU64,
    /// Test seam: plans resampled after a too-large send.
    #[cfg(test)]
    replans: AtomicU64,
    /// Legs the path-health prober last heard nothing back from, which the
    /// routing plan keeps user traffic off. Indexed like `clients`, which
    /// only ever grows, so an index keeps naming the same leg.
    unresponsive: PlMutex<Vec<usize>>,
    /// Flips to `true` once, when [`Self::seal`] runs.
    sealed_tx: watch::Sender<bool>,
    /// The drain advisory this session last announced. See
    /// [`Self::first_sighting_of_drain`].
    drain_announced: PlMutex<Option<ExitDrainAdvisory>>,
}

impl MultiHopBundle {
    /// Wraps `clients` (non-empty, truncated to
    /// [`MAX_BONDED_CONNECTIONS`]) and spawns the per-session downlink
    /// readers. The bundle is sealed: [`Self::add_client`] refuses.
    ///
    /// # Panics
    ///
    /// Panics if `clients` is empty: the supervisor only builds a
    /// bundle after at least the primary dial succeeded. Panics as well
    /// if they terminate at more than one exit: everything the bundle
    /// decodes is charged to one exit ([`Self::exit_id`]), and the
    /// supervisor bonds every session of a bundle to one dialled circuit.
    #[must_use]
    pub fn new(clients: Vec<Arc<MultiHopClient>>) -> Arc<Self> {
        let bundle = Self::new_unsealed(clients);
        bundle.seal();
        bundle
    }

    /// Like [`Self::new`] but keeps the bundle open for late-bonded
    /// secondaries ([`Self::add_client`]). The caller MUST eventually
    /// [`Self::seal`] it, else `recv()` cannot report the all-sessions-
    /// dead condition.
    ///
    /// # Panics
    ///
    /// Panics if `clients` is empty or terminates at more than one exit
    /// (same invariants as [`Self::new`]).
    #[must_use]
    pub fn new_unsealed(mut clients: Vec<Arc<MultiHopClient>>) -> Arc<Self> {
        assert!(!clients.is_empty(), "bundle requires at least one session");
        let exit = clients[0].exit_id();
        assert!(
            clients.iter().all(|c| c.exit_id() == exit),
            "every bonded session must terminate at one exit"
        );
        clients.truncate(MAX_BONDED_CONNECTIONS);
        let (merged_tx, merged_rx) = mpsc::channel(MERGED_DOWNLINK_BOUND);
        let (closed_tx, _) = watch::channel(None);
        let reader_tasks = clients
            .iter()
            .map(|client| Self::spawn_reader(client.clone(), merged_tx.clone(), closed_tx.clone()))
            .collect();
        let plan =
            RoutingPlan::from_budgets(clients.iter().map(|c| c.max_inner_payload()).collect(), &[]);
        Arc::new(Self {
            clients: RwLock::new(clients),
            rr: AtomicUsize::new(0),
            merged_rx: tokio::sync::Mutex::new(merged_rx),
            merged_weak: merged_tx.downgrade(),
            merged_tx: PlMutex::new(Some(merged_tx)),
            closed_tx,
            reader_tasks: PlMutex::new(reader_tasks),
            real_tx: AtomicU64::new(0),
            real_rx: AtomicU64::new(0),
            answerable_tx: AtomicU64::new(0),
            source_addresses: OnceLock::new(),
            probe_tap: RwLock::new(None),
            route_tap: RwLock::new(None),
            lease_tap: RwLock::new(None),
            routing: RwLock::new(plan),
            routing_tick: AtomicU64::new(0),
            #[cfg(test)]
            replans: AtomicU64::new(0),
            unresponsive: PlMutex::new(Vec::new()),
            sealed_tx: watch::channel(false).0,
            drain_announced: PlMutex::new(None),
        })
    }

    /// Whether a late secondary may still be attached: only to an
    /// unsealed bundle that is below the hard connection cap. Pure so
    /// the refusal branches are unit-testable without a live QUIC
    /// session (which `add_client` otherwise requires).
    fn attach_decision(sealed: bool, current_len: usize) -> bool {
        !sealed && current_len < MAX_BONDED_CONNECTIONS
    }

    /// Attaches one late-bonded session: spawns its downlink reader and
    /// makes it eligible for uplink flow pinning. Returns `false`
    /// without touching `client` when the bundle is sealed, already
    /// at [`MAX_BONDED_CONNECTIONS`], or `client` terminates at another
    /// exit than the bundle's [`Self::exit_id`] (the caller then closes
    /// it).
    pub fn add_client(&self, client: Arc<MultiHopClient>) -> bool {
        let tx_guard = self.merged_tx.lock();
        let mut clients = self.clients.write();
        if !Self::attach_decision(tx_guard.is_none(), clients.len()) {
            return false;
        }
        if client.exit_id() != clients[0].exit_id() {
            return false;
        }
        let Some(merged_tx) = tx_guard.as_ref() else {
            return false;
        };
        let reader = Self::spawn_reader(client.clone(), merged_tx.clone(), self.closed_tx.clone());
        clients.push(client);
        self.reader_tasks.lock().push(reader);
        let budgets = clients.iter().map(|c| c.max_inner_payload()).collect();
        drop(clients);
        // A width change re-indexes every leg, so the cached plan is stale
        // the instant the secondary lands: refresh it here rather than let
        // the packet tick route against indices that no longer mean the
        // same thing.
        let unresponsive = self.unresponsive.lock().clone();
        *self.routing.write() = RoutingPlan::from_budgets(budgets, &unresponsive);
        true
    }

    /// Closes the bundle for [`Self::add_client`]. Idempotent. Must run
    /// once background bonding is done so the merged downlink channel
    /// can close when every reader terminates (the `recv()` error
    /// path the supervisor's redial relies on).
    pub fn seal(&self) {
        self.merged_tx.lock().take();
        self.sealed_tx.send_replace(true);
    }

    /// Whether `advisory` is news for this session, recording it as
    /// announced. An exit repeats its drain advisory on every leg every few
    /// seconds until the client leaves, so only a change of advisory, or a
    /// new session, is worth saying out loud again.
    pub fn first_sighting_of_drain(&self, advisory: ExitDrainAdvisory) -> bool {
        self.drain_announced.lock().replace(advisory) != Some(advisory)
    }

    /// Resolves once the bundle is sealed: every leg it will ever have is
    /// attached.
    pub async fn sealed(&self) {
        let mut sealed = self.sealed_tx.subscribe();
        // The sender lives as long as `self`, so the wait cannot fail.
        let _ = sealed.wait_for(|sealed| *sealed).await;
    }

    /// Keeps user traffic off `legs`, the ones the path-health prober last
    /// heard nothing back from, and puts every other leg back in the
    /// routing plan. See [`RoutingPlan`].
    pub(crate) fn set_unresponsive_legs(&self, legs: Vec<usize>) {
        {
            let mut current = self.unresponsive.lock();
            if *current == legs {
                return;
            }
            *current = legs;
        }
        self.refresh_routing_plan();
    }

    fn spawn_reader(
        client: Arc<MultiHopClient>,
        tx: mpsc::Sender<Vec<u8>>,
        closed_tx: watch::Sender<Option<quinn::ConnectionError>>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                match client.recv().await {
                    Ok(payload) => {
                        if tx.send(payload).await.is_err() {
                            return; // bundle consumer gone
                        }
                    }
                    Err(MultiHopError::Recv(e)) => {
                        // Session-fatal: surface the first such
                        // error as the bundle's close reason.
                        closed_tx.send_if_modified(|slot| {
                            if slot.is_none() {
                                *slot = Some(e);
                                true
                            } else {
                                false
                            }
                        });
                        return;
                    }
                    Err(e) => {
                        // Per-frame error (decode, dummy filter
                        // edge): paced by datagram arrival, never
                        // a hot loop.
                        tracing::trace!(error = %e, "bundle reader transient error");
                    }
                }
            }
        })
    }

    /// Number of currently bonded sessions (grows while background
    /// bonding attaches secondaries to an unsealed bundle).
    #[must_use]
    pub fn num_connections(&self) -> usize {
        self.clients.read().len()
    }

    /// The session whose setup-stream `IpAssign` drives the TUN
    /// addressing (index 0).
    #[must_use]
    pub fn primary(&self) -> Arc<MultiHopClient> {
        self.clients.read()[0].clone()
    }

    /// The one exit every session of this bundle terminates at, and so the
    /// exit that sealed whatever the bundle decodes: [`Self::new`] and
    /// [`Self::add_client`] admit no session to any other exit.
    #[must_use]
    pub fn exit_id(&self) -> ExitId {
        self.clients.read()[0].exit_id()
    }

    /// The relay the primary session entered the circuit through: with
    /// [`Self::exit_id`], the circuit the bundle carries traffic on. A
    /// deployer reads it off the published session to tell which circuit is
    /// live, since a cold redial after a retarget moves the session without
    /// any swap to report.
    #[must_use]
    pub fn relay_id(&self) -> Option<[u8; 16]> {
        self.clients.read()[0].relay_id()
    }

    /// Snapshot of the bonded sessions, primary first.
    #[must_use]
    pub fn clients(&self) -> Vec<Arc<MultiHopClient>> {
        self.clients.read().clone()
    }

    /// Delivers what `predecessor` still receives through this bundle's
    /// [`Self::recv`], until the predecessor's sessions end.
    ///
    /// An exit that keeps the session's address for the overlap (the
    /// placement hint names it) holds the old connections and the new ones
    /// under that one address, and spreads the downlink over all of them
    /// until it learns the old ones closed. The consumer reads only the
    /// published bundle, so without this every packet the exit put on an old
    /// connection after the swap would be read by nobody. Only IP packets are
    /// handed over: a control frame or a padding dummy names the old session
    /// and means nothing on this one.
    #[must_use]
    pub fn take_over_downlink(&self, predecessor: Arc<MultiHopBundle>) -> DownlinkHandover {
        let delivered = Arc::new(AtomicU64::new(0));
        let into = self.merged_weak.clone();
        let task = tokio::spawn({
            let delivered = Arc::clone(&delivered);
            async move {
                while let Ok(payload) = predecessor.recv().await {
                    if !matches!(payload.first().map(|b| b >> 4), Some(4 | 6)) {
                        continue;
                    }
                    let Some(into) = into.upgrade() else {
                        return;
                    };
                    if into.send(payload).await.is_err() {
                        return;
                    }
                    delivered.fetch_add(1, Ordering::Relaxed);
                }
            }
        });
        DownlinkHandover { delivered, task }
    }

    /// Resolves once every session's close has been sent to its peer, or
    /// after `bound`. Call it after closing the sessions: a firewall that
    /// stops letting the bundle reach its relay before then drops the close,
    /// and the exit then keeps the sessions until its idle timeout.
    pub async fn close_sent(&self, bound: std::time::Duration) {
        let clients = self.clients();
        let _ = tokio::time::timeout(bound, async {
            for client in &clients {
                client.close_sent().await;
            }
        })
        .await;
    }

    /// Clones of every session's Quinn connection, for
    /// `warrenguard_transport_core::spawn_path_probe`.
    #[must_use]
    pub fn clone_connections(&self) -> Vec<Connection> {
        self.clients.read().iter().map(|c| c.clone_conn()).collect()
    }

    /// Recomputes the cached [`RoutingPlan`] from the live per-leg budgets.
    ///
    /// Deliberately samples every leg in one pass: reading a leg's budget
    /// locks its Quinn connection, so this is the only place in the engine
    /// allowed to pay that cost.
    fn refresh_routing_plan(&self) {
        let budgets: Vec<usize> = self
            .clients
            .read()
            .iter()
            .map(|c| c.max_inner_payload())
            .collect();
        let unresponsive = self.unresponsive.lock().clone();
        *self.routing.write() = RoutingPlan::from_budgets(budgets, &unresponsive);
    }

    /// Session that must carry `pkt`: the flow-pinned leg when it is usable
    /// and wide enough, else the nearest leg that can take the packet. See
    /// [`RoutingPlan`] for the policy and why one leg's collapse must not
    /// reach the other seven.
    ///
    /// A flow keeps its pinned session at a given usable-leg set; a width
    /// change (background bonding completing) or a leg entering or leaving
    /// quarantine may re-pin flows once, exactly like a reconnect re-pins
    /// them, which QUIC datagram delivery tolerates (no per-flow ordering
    /// promise across different sessions is ever made to the exit).
    fn pick(&self, pkt: &[u8]) -> (Arc<MultiHopClient>, usize) {
        if self
            .routing_tick
            .fetch_add(1, Ordering::Relaxed)
            .is_multiple_of(ROUTING_PLAN_REFRESH_PACKETS)
        {
            self.refresh_routing_plan();
        }
        let hash = warrenguard_transport_core::flow_hash_5tuple(pkt);
        // The round-robin cursor only advances for packets that have no
        // 5-tuple to hash, so hashed flows never consume its sequence.
        let rr = if hash.is_none() {
            self.rr.fetch_add(1, Ordering::Relaxed)
        } else {
            0
        };
        let (idx, planned) = {
            let plan = self.routing.read();
            let idx = plan.route(hash, rr, pkt.len());
            (idx, plan.budgets.get(idx).copied().unwrap_or(0))
        };
        let clients = self.clients.read();
        // The plan can lag a width change by up to one refresh, so an index
        // it produced is not guaranteed to still exist.
        let client = clients
            .get(idx)
            .unwrap_or_else(|| &clients[clients.len() - 1])
            .clone();
        (client, planned)
    }

    /// Test seam: how many times a too-large send resampled the plan.
    #[cfg(test)]
    pub(crate) fn replans_for_test(&self) -> u64 {
        self.replans.load(Ordering::Relaxed)
    }

    /// Seals and sends one inner packet on its flow-pinned session.
    ///
    /// # Errors
    ///
    /// Propagates [`MultiHopClient::send`] errors of the picked session.
    pub async fn send(&self, payload: &[u8]) -> Result<(), MultiHopError> {
        let (client, planned) = self.pick(payload);
        let mut sent = client.send(payload).await;
        if planned >= payload.len()
            && matches!(
                sent,
                Err(MultiHopError::Send(quinn::SendDatagramError::TooLarge))
            )
        {
            // The cached plan said the picked leg could carry this packet, and
            // its MTU has fallen since (a black-hole verdict). The scheduled
            // refresh counts uplink packets across the whole bond, which a
            // bond whose only traffic is a flow stalled on exactly this drop
            // (one retransmission per timeout) does not reach for minutes.
            // Resample now and route once more; a packet no leg can carry
            // still fails, and the pump then reflects the refreshed budget.
            // A plan that already knew no leg fits is not resampled: that
            // costs a lock on every leg's connection, on every such packet.
            self.refresh_routing_plan();
            #[cfg(test)]
            self.replans.fetch_add(1, Ordering::Relaxed);
            sent = self.pick(payload).0.send(payload).await;
        }
        // Padding rides `send_daita_padding`, so everything sent here is
        // real user traffic: feed the liveness accounting directly (see
        // `real_traffic_totals`).
        if sent.is_ok() {
            self.note_real_uplink();
            if self.exit_admits(payload) {
                self.answerable_tx.fetch_add(1, Ordering::Relaxed);
            }
        }
        sent
    }

    /// Whether the exit's anti-spoof gate lets `packet` through, judged by
    /// the same function the exit runs. Until the session's addresses are
    /// named there is nothing to judge against, and every packet counts.
    fn exit_admits(&self, packet: &[u8]) -> bool {
        self.source_addresses.get().is_none_or(|&(v4, v6)| {
            warrenguard_transport_core::ip_parse::classify_source(packet, v4, v6).is_none()
        })
    }

    /// The packet to write back into the TUN instead of sending `packet`,
    /// when the exit's anti-spoof gate would refuse its source: see
    /// [`warrenguard_transport_core::reject_stale_source`]. `None` until the
    /// session's addresses are named, and for every packet the exit admits.
    #[must_use]
    pub fn stale_source_answer(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let &(v4, v6) = self.source_addresses.get()?;
        let refusal = warrenguard_transport_core::classify_source(packet, v4, v6)?;
        warrenguard_transport_core::uplink_reject_stale_source(packet, refusal)
    }

    /// Seals and sends one path-health probe on the leg at `leg`, WITHOUT
    /// feeding the real-traffic liveness counters: engine-generated probes
    /// must never satisfy (or trip) the app-traffic dead-path watches.
    ///
    /// The leg is explicit because the prober's whole value is comparing a
    /// small and a large probe **on one leg**: routed by [`Self::pick`],
    /// an ICMP probe has no 5-tuple to hash, falls into the round-robin
    /// branch, and the two halves of a pair leave on two different legs,
    /// which is how a collapsed leg went unnoticed for six minutes on
    /// 2026-08-10. Quarantined legs are probed too: the probe is how a
    /// quarantined leg proves it deserves to come back.
    ///
    /// Synchronous, so the prober never holds the bundle across a wait (see
    /// [`Self::lifetime`]).
    ///
    /// # Errors
    ///
    /// Propagates [`MultiHopClient::send_packet`] errors of that leg. Returns
    /// [`MultiHopError::NoSession`] when `leg` is out of range.
    pub fn send_probe_on(&self, leg: usize, payload: &[u8]) -> Result<(), MultiHopError> {
        let client = self
            .clients
            .read()
            .get(leg)
            .cloned()
            .ok_or(MultiHopError::NoSession)?;
        client.send_packet(payload)
    }

    /// A handle on this bundle's life that does not keep it alive, for an
    /// observer that holds only a `Weak` on it and must wait: an observer
    /// that upgrades to wait keeps a torn-down tunnel's sessions open until
    /// its wait ends, because the bundle closes them on its drop.
    pub(crate) fn lifetime(&self) -> BundleLifetime {
        BundleLifetime {
            closed: self.closed_tx.subscribe(),
            sealed: self.sealed_tx.subscribe(),
        }
    }

    /// Per-leg inner budgets, indexed like [`Self::clients`]: what the
    /// prober sizes each leg's large probe against, and what names a leg
    /// that has fallen out of family in a log line.
    #[must_use]
    pub fn leg_inner_payloads(&self) -> Vec<usize> {
        self.clients
            .read()
            .iter()
            .map(|c| c.max_inner_payload())
            .collect()
    }

    /// Installs the path-health reply intercept consulted by
    /// [`Self::recv`]. The supervisor installs the SAME tap on every
    /// bundle it publishes so probe sequencing survives overlap swaps.
    pub fn set_probe_tap(&self, tap: Arc<crate::path_health::ProbeTap>) {
        *self.probe_tap.write() = Some(tap);
    }

    /// Installs the route admission intercept consulted by [`Self::recv`].
    pub(crate) fn set_route_tap(&self, tap: crate::route_anchor::RouteTap) {
        *self.route_tap.write() = Some(tap);
    }

    /// Installs the lease refresh intercept consulted by [`Self::recv`].
    pub(crate) fn set_lease_tap(&self, tap: crate::lease_refresh::LeaseTap) {
        *self.lease_tap.write() = Some(tap);
    }

    /// Hands a route or lease control message to its intercept. `true` when
    /// it was one and was taken.
    fn intercept_route_control(&self, payload: &[u8]) -> bool {
        let route_tap = self.route_tap.read();
        let lease_tap = self.lease_tap.read();
        if route_tap.is_none() && lease_tap.is_none() {
            return false;
        }
        let Ok(Some(msg)) = warrenguard_multihop::try_decode_control(payload) else {
            return false;
        };
        if let Some(tap) = lease_tap.as_ref()
            && let warrenguard_multihop::WarrenControlMessage::LeaseRefreshAck { status } = msg
        {
            let _ = tap.send(warrenguard_multihop::LeaseRefreshStatus::from_code(status));
            return true;
        }
        let Some(tap) = route_tap.as_ref() else {
            return false;
        };
        match crate::route_anchor::RouteDownlink::from_control(&msg) {
            Some(route) => {
                let _ = tap.send(route);
                true
            }
            None => false,
        }
    }

    /// Sends one DAITA padding frame on the next round-robin session,
    /// so cover traffic spreads across every bonded connection.
    ///
    /// # Errors
    ///
    /// Propagates [`MultiHopClient::send_daita_padding`] errors.
    pub async fn send_daita_padding(&self) -> Result<usize, MultiHopError> {
        let client = {
            let clients = self.clients.read();
            let idx = self.rr.fetch_add(1, Ordering::Relaxed) % clients.len();
            clients[idx].clone()
        };
        client.send_daita_padding().await
    }

    /// Sends one idle-cover dummy of `padding_len` padding bytes on the next
    /// round-robin session, spreading cover across every bonded connection
    /// exactly like [`Self::send_daita_padding`]. Unlike DAITA padding (which
    /// auto-sizes to the path MTU) the caller picks the length, so the
    /// jittered, size-varied idle-cover scheduler drives the on-wire size.
    ///
    /// # Errors
    ///
    /// Propagates [`MultiHopClient::send_cover_traffic`] errors.
    pub fn send_cover_traffic(&self, padding_len: usize) -> Result<(), MultiHopError> {
        let client = {
            let clients = self.clients.read();
            let idx = self.rr.fetch_add(1, Ordering::Relaxed) % clients.len();
            clients[idx].clone()
        };
        client.send_cover_traffic(padding_len)
    }

    /// Receives the next decoded inner packet from any bonded session.
    /// Path-health echo replies are consumed here (handed to the prober
    /// through the installed tap) so probe traffic never reaches the
    /// consumer or the TUN.
    ///
    /// # Errors
    ///
    /// [`MultiHopError::Recv`] once every reader has terminated (the
    /// bundle is dead and the supervisor is about to redial).
    pub async fn recv(&self) -> Result<Vec<u8>, MultiHopError> {
        let mut rx = self.merged_rx.lock().await;
        loop {
            match rx.recv().await {
                Some(payload) => {
                    // Cheap shape pre-check before touching the tap
                    // lock: IPv4 + protocol ICMP is the only thing a
                    // probe reply can be.
                    if payload.len() >= 28
                        && payload[0] >> 4 == 4
                        && payload[9] == 1
                        && let Some(tap) = self.probe_tap.read().as_ref()
                        && tap.try_intercept(&payload)
                    {
                        continue;
                    }
                    if payload.first() == Some(&warrenguard_multihop::CONTROL_FIRST_BYTE)
                        && self.intercept_route_control(&payload)
                    {
                        continue;
                    }
                    return Ok(payload);
                }
                None => return Err(MultiHopError::Recv(self.closed().await)),
            }
        }
    }

    /// Resolves when ANY bonded session dies, with that session's close
    /// error. Mirrors `MultiHopClient::closed` for `n = 1`.
    pub async fn closed(&self) -> quinn::ConnectionError {
        let mut rx = self.closed_tx.subscribe();
        loop {
            if let Some(e) = rx.borrow().clone() {
                return e;
            }
            if rx.changed().await.is_err() {
                // Sender gone (bundle dropped mid-await): report a local
                // close, the supervisor is tearing down anyway.
                return quinn::ConnectionError::LocallyClosed;
            }
        }
    }

    /// Closes every bonded session with the forced-reconnect code; the
    /// supervisor observes the bundle close and redials all N.
    pub fn force_close_for_reconnect(&self) {
        for client in self.clients.read().iter() {
            client.force_close_for_reconnect();
        }
    }

    /// First definitive policy-rejection reason any session carries.
    #[must_use]
    pub fn rejection_reason(&self) -> Option<RejectionReason> {
        self.clients
            .read()
            .iter()
            .find_map(|c| c.rejection_reason())
    }

    /// WIDEST datagram budget any usable leg can carry, for reporting a
    /// packet the bond had to drop.
    ///
    /// A max, not a min, and only because [`Self::pick`] already routes a
    /// packet to whatever leg can take it: reaching a `TooLarge` drop means
    /// NO leg could, so the widest is both the truthful ceiling to log and
    /// the correct next-hop MTU to reflect back as PTB. Sizing anything that
    /// must FIT every leg belongs to [`Self::max_inner_payload`].
    #[must_use]
    pub fn max_datagram_size(&self) -> Option<usize> {
        // Cloning the (at most eight) usable indices keeps the two locks
        // from ever nesting. This is the drop-report path, not a hot one.
        let usable = self.routing.read().usable.clone();
        let clients = self.clients.read();
        usable
            .iter()
            .filter_map(|&i| clients.get(i).and_then(|c| c.max_datagram_size()))
            .max()
    }

    /// Largest inner IP packet EVERY usable leg can currently carry in one
    /// datagram: the live "effective inner MTU" of the tunnel, which the
    /// pumps clamp TCP MSS and reflect PMTUD against on reduced-MTU
    /// underlays.
    ///
    /// Quarantined legs are excluded, so one leg collapsing to Quinn's base
    /// MTU no longer drags the whole bond under [`QUIC_SAFE_INNER_MTU`] and
    /// kills inner QUIC on the seven healthy ones. Served from the cached
    /// [`RoutingPlan`], so it lags a real change by at most
    /// [`ROUTING_PLAN_REFRESH_PACKETS`] uplink packets.
    #[must_use]
    pub fn max_inner_payload(&self) -> usize {
        self.routing.read().published
    }

    /// Primary session's Quinn stats (bench scraping; per-session stats
    /// are reachable through [`Self::clients`]).
    #[must_use]
    pub fn quinn_stats(&self) -> quinn::ConnectionStats {
        self.primary().quinn_stats()
    }

    /// Records one REAL uplink packet (from the TUN, not DAITA padding or
    /// idle cover) successfully handed to a session.
    pub fn note_real_uplink(&self) {
        self.real_tx.fetch_add(1, Ordering::Relaxed);
    }

    /// Records one REAL downlink packet (decoded IP, not a 0xFF dummy or
    /// a control frame) successfully written to the TUN.
    pub fn note_real_downlink(&self) {
        self.real_rx.fetch_add(1, Ordering::Relaxed);
    }

    /// Names the inner addresses the exit assigned this session, which is
    /// what its anti-spoof gate admits as a source. A session keeps the
    /// addresses its setup assigned, so only the first call takes effect.
    pub fn set_source_addresses(&self, v4: Ipv4Addr, v6: Option<Ipv6Addr>) {
        let _ = self.source_addresses.set((v4, v6));
    }

    /// Real uplink packets sent so far that the exit can answer: those whose
    /// source its anti-spoof gate admits (see [`Self::set_source_addresses`]).
    ///
    /// The one-way dead-path watch reads this rather than the real uplink
    /// total. A quiet host keeps sending what the exit refuses by design (its
    /// stack's link-local chatter, the tail of connections opened outside the
    /// tunnel), and nothing ever answers those, on a healthy path as on a
    /// dead one.
    #[must_use]
    pub fn answerable_uplink_total(&self) -> u64 {
        self.answerable_tx.load(Ordering::Relaxed)
    }

    /// Cumulative (real uplink, real downlink) packet counts recorded by
    /// the supervised pumps. Liveness watches MUST sample this instead of
    /// Quinn's datagram frame counters: an armed exit pads its downlink
    /// with dummies and a DAITA client pads its uplink, so frame counters
    /// keep advancing on a tunnel that carries no user traffic at all
    /// (a dead uplink can sit "Connected" behind a rain of exit
    /// dummies). A watch that expects an answer to what went up samples
    /// [`Self::answerable_uplink_total`] for its uplink half.
    #[must_use]
    pub fn real_traffic_totals(&self) -> (u64, u64) {
        (
            self.real_tx.load(Ordering::Relaxed),
            self.real_rx.load(Ordering::Relaxed),
        )
    }

    /// Field-wise sum of every bonded session's metrics snapshot, so a
    /// bundle reads like one session in the CLI/bench summaries.
    #[must_use]
    pub fn metrics(&self) -> crate::multihop::MultiHopMetricsSnapshot {
        let mut total = crate::multihop::MultiHopMetricsSnapshot::default();
        for m in self.clients.read().iter().map(|c| c.metrics()) {
            total.frames_sent += m.frames_sent;
            total.frames_recv += m.frames_recv;
            total.bytes_sent += m.bytes_sent;
            total.bytes_recv += m.bytes_recv;
            total.rekey_count += m.rekey_count;
            total.replay_rejects += m.replay_rejects;
            total.decode_errors += m.decode_errors;
            total.unexpected_exit_id += m.unexpected_exit_id;
            total.decode_fallback_to_old_epoch += m.decode_fallback_to_old_epoch;
        }
        total
    }

    /// Closes every bonded session with the given application code.
    pub fn close(&self, code: u32, reason: &[u8]) {
        for client in self.clients.read().iter() {
            client.close(code, reason);
        }
    }

    /// Primary session's local UDP socket address. The migration
    /// watchdog uses it to detect a stale source interface after a
    /// route change.
    ///
    /// # Errors
    ///
    /// Propagates the underlying `Endpoint::local_addr` I/O error.
    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.primary().local_addr()
    }

    /// Rebinds the PRIMARY session's endpoint to `socket` (migration
    /// watchdog bypass nudge). Primary-only because one socket cannot serve
    /// N endpoints: each leg owns its own, so a caller-injected socket has
    /// exactly one possible destination. Production migration goes through
    /// [`Self::rebind_wildcard`], which builds one fresh socket per leg.
    ///
    /// Hidden raw seam, like [`MultiHopClient::rebind`]: the caller owns the
    /// escape contract of the socket it injects.
    ///
    /// # Errors
    ///
    /// Propagates [`MultiHopClient::rebind`]: the primary rides the
    /// TLS-over-TCP carrier, or `Endpoint::rebind` refused the socket.
    #[doc(hidden)]
    pub fn rebind(&self, socket: std::net::UdpSocket) -> Result<(), RebindError> {
        self.primary().rebind(socket)
    }

    /// Rebinds EVERY bonded session onto its own fresh wildcard socket built
    /// under `policy`, exactly as [`MultiHopClient::rebind_wildcard`] does at
    /// dial time.
    ///
    /// Every leg, because a leg left on the socket of a network the client has
    /// walked away from is not merely slow to die: QUIC emits its
    /// CONNECTION_CLOSE once and never retransmits it, and a UDP send on a
    /// dead interface is discarded without surfacing an error, so that leg's
    /// close never reaches the relay. The exit keeps the corresponding
    /// downlink sender registered and black-holes that leg's share of the
    /// traffic until an idle timeout eventually reaps it.
    ///
    /// One leg's failure never costs the others theirs: a leg whose bind,
    /// escape policy or `Endpoint::rebind` failed simply keeps its current
    /// socket, and a leg riding the TLS-over-TCP carrier is skipped (it has no
    /// UDP socket to swap; its recovery path is a redial).
    ///
    /// # Errors
    ///
    /// Only when NOT ONE leg moved, so the caller can tell a partial migration
    /// (recoverable, at least one path is fresh) from a bundle that could not
    /// migrate at all: [`RebindError::OverCarrier`] when every leg rides the
    /// carrier, otherwise the first failure a leg reported.
    pub fn rebind_wildcard(&self, policy: RebindPolicy) -> Result<(), RebindError> {
        let mut rebound = 0usize;
        let mut first_err = None;
        // Snapshot first: a rebind binds a socket and applies an escape policy,
        // and holding the leg lock across N of those would stall a background
        // bonding attach behind syscalls.
        for client in self.clients() {
            match client.rebind_wildcard(policy) {
                Ok(()) => rebound += 1,
                Err(RebindError::OverCarrier) => {}
                Err(e) => {
                    // Keep going: the remaining legs can still be saved, and
                    // this one simply keeps the socket it had.
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                }
            }
        }
        if rebound > 0 {
            return Ok(());
        }
        Err(first_err.unwrap_or(RebindError::OverCarrier))
    }

    /// `true` when the primary session rides the TLS-over-TCP carrier, so the
    /// bundle cannot migrate and must redial instead.
    #[must_use]
    pub fn is_over_carrier(&self) -> bool {
        self.primary().is_over_carrier()
    }
}

/// See [`MultiHopBundle::lifetime`].
#[derive(Clone)]
pub(crate) struct BundleLifetime {
    closed: watch::Receiver<Option<quinn::ConnectionError>>,
    sealed: watch::Receiver<bool>,
}

impl BundleLifetime {
    /// Resolves once a session of the bundle died or the bundle was dropped.
    pub(crate) async fn ended(&mut self) {
        // An `Err` is the bundle's drop, which ends it too.
        let _ = self.closed.wait_for(Option::is_some).await;
    }

    /// Resolves once the bundle is sealed, `false` when it was dropped first.
    pub(crate) async fn sealed(&mut self) -> bool {
        self.sealed.wait_for(|sealed| *sealed).await.is_ok()
    }
}

impl Drop for MultiHopBundle {
    fn drop(&mut self) {
        for task in self.reader_tasks.lock().iter() {
            task.abort();
        }
        // Close the QUIC sessions explicitly: aborting the readers only
        // drops THIS bundle's handles, but detached observers (the
        // client-side path probe holds `Connection` clones from
        // `clone_connections`) keep the connections referenced, and the
        // 20 s transport keep-alive then sustains them forever. Without
        // this close, a torn-down tunnel leaves N zombie sessions
        // heartbeating the exit indefinitely (observed).
        // Idempotent: sessions already closed by
        // `force_close_for_reconnect` ignore the second close.
        for client in self.clients.read().iter() {
            client.close(0, b"bundle dropped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The attach gate is the refusal contract of `add_client`, extracted
    // pure so the branch logic itself is unit-tested without a live
    // `MultiHopClient`. The full attach/grow/Drop path (needing a real QUIC
    // session) is covered by `live_tests` below.

    #[test]
    fn attach_refused_once_sealed() {
        assert!(
            !MultiHopBundle::attach_decision(true, 1),
            "a sealed bundle must refuse late secondaries"
        );
    }

    #[test]
    fn attach_refused_at_the_hard_cap() {
        assert!(
            !MultiHopBundle::attach_decision(false, MAX_BONDED_CONNECTIONS),
            "an unsealed bundle at MAX_BONDED_CONNECTIONS must refuse more"
        );
    }

    #[test]
    fn attach_allowed_while_unsealed_and_below_cap() {
        assert!(
            MultiHopBundle::attach_decision(false, 1),
            "an unsealed sub-cap bundle must accept a secondary"
        );
        assert!(
            MultiHopBundle::attach_decision(false, MAX_BONDED_CONNECTIONS - 1),
            "the last slot below the cap is still attachable"
        );
    }

    // The routing plan is the whole bond-level MTU policy, extracted pure so
    // the quarantine and the size-aware fallback are exhaustively testable
    // without eight live QUIC sessions.

    #[test]
    fn a_leg_under_the_quic_floor_with_a_healthier_peer_is_quarantined() {
        // The 2026-08-10 shape: seven legs at 1242, one collapsed to the
        // QUIC base MTU. The collapsed leg must stop dictating the bond.
        let plan = RoutingPlan::from_budgets(vec![1242, 1242, 1242, 1076], &[]);
        assert_eq!(plan.usable, vec![0, 1, 2]);
        assert_eq!(
            plan.published, 1242,
            "one collapsed leg must not drag the published budget under the QUIC floor"
        );
    }

    #[test]
    fn the_best_leg_is_never_quarantined() {
        // A session on the TLS-over-TCP carrier is legitimately under the
        // floor on EVERY leg (CARRIER_MAX_INNER_MTU is 1100 on purpose).
        // Quarantining them all would leave nothing to send on.
        let uniform = RoutingPlan::from_budgets(vec![1100, 1100, 1100], &[]);
        assert_eq!(uniform.usable, vec![0, 1, 2]);
        assert_eq!(uniform.published, 1100);

        let ragged = RoutingPlan::from_budgets(vec![1076, 1100], &[]);
        assert_eq!(ragged.usable, vec![1], "the worse sub-floor leg is dropped");
        assert_eq!(ragged.published, 1100);

        let single = RoutingPlan::from_budgets(vec![900], &[]);
        assert_eq!(single.usable, vec![0], "a lone leg is always usable");
        assert_eq!(single.published, 900);
    }

    #[test]
    fn a_leg_at_or_above_the_quic_floor_is_kept_even_when_it_is_the_worst() {
        // Above the floor a smaller leg is merely slower, and dropping it
        // would throw away capacity for nothing.
        let plan = RoutingPlan::from_budgets(vec![1400, 1228], &[]);
        assert_eq!(plan.usable, vec![0, 1]);
        assert_eq!(plan.published, 1228);
    }

    #[test]
    fn route_never_hands_a_packet_to_a_quarantined_leg() {
        let plan = RoutingPlan::from_budgets(vec![1242, 1242, 1076], &[]);
        for hash in 0..24u64 {
            let leg = plan.route(Some(hash), 0, 800);
            assert_ne!(leg, 2, "hash {hash} must not land on the quarantined leg");
        }
        for rr in 0..24 {
            assert_ne!(plan.route(None, rr, 800), 2, "round-robin must skip it too");
        }
    }

    #[test]
    fn route_falls_back_to_a_leg_that_can_carry_an_oversized_packet() {
        // Every leg is above the floor so all stay usable, but only some
        // can take this packet. Dropping it while a capable leg sits idle
        // is the defect that black-holed inner QUIC.
        //
        // The widest leg is deliberately NOT the first that fits: the scan
        // takes the nearest capable leg from the pin, which spreads
        // oversized flows instead of piling them all on one leg, and it is
        // what tells this branch apart from the undeliverable fallback.
        let plan = RoutingPlan::from_budgets(vec![1240, 1300, 1400], &[]);
        assert_eq!(plan.usable, vec![0, 1, 2]);
        assert_eq!(
            plan.route(Some(0), 0, 800),
            0,
            "a packet that fits stays on its pinned leg"
        );
        assert_eq!(
            plan.route(Some(0), 0, 1300),
            1,
            "a packet too large for the pinned leg moves to the nearest one that fits"
        );
    }

    #[test]
    fn route_attributes_an_undeliverable_packet_to_the_widest_leg() {
        // No leg can take it: the drop is unavoidable, but it must be
        // charged to the widest leg so the counter and the reflected PTB
        // carry the largest MTU actually achievable.
        let plan = RoutingPlan::from_budgets(vec![1240, 1400, 1300], &[]);
        assert_eq!(plan.route(Some(0), 0, 1500), 1);
    }

    #[test]
    fn route_is_stable_for_a_given_flow() {
        let plan = RoutingPlan::from_budgets(vec![1242, 1242, 1242, 1076], &[]);
        let first = plan.route(Some(0xdead_beef), 0, 900);
        for _ in 0..8 {
            assert_eq!(
                plan.route(Some(0xdead_beef), 0, 900),
                first,
                "flow pinning must be deterministic across calls"
            );
        }
    }

    #[test]
    fn a_leg_that_answers_no_probe_carries_no_flow() {
        let plan = RoutingPlan::from_budgets(vec![1400; 4], &[2]);
        assert_eq!(plan.usable, vec![0, 1, 3]);
        for hash in 0..1_000u64 {
            assert_ne!(
                plan.route(Some(hash), 0, 900),
                2,
                "flow {hash} was pinned to the leg that answers nothing"
            );
        }
    }

    #[test]
    fn a_leg_that_answers_no_probe_leaves_the_published_budget_alone() {
        // The verdict flips with one sweep; the budget the MSS clamp and the
        // PTB reflection read must not flip with it.
        let plan = RoutingPlan::from_budgets(vec![1400, 1300, 1400], &[1]);
        assert_eq!(plan.usable, vec![0, 2]);
        assert_eq!(plan.published, 1300);
    }

    #[test]
    fn a_bond_whose_every_leg_answers_no_probe_keeps_routing_on_all_of_them() {
        // Taking every leg out would leave the packet nowhere to go; the
        // bond-level verdict owns that case.
        let plan = RoutingPlan::from_budgets(vec![1400; 3], &[0, 1, 2]);
        assert_eq!(plan.usable, vec![0, 1, 2]);
    }

    #[test]
    fn an_empty_bundle_plan_is_inert_rather_than_panicking() {
        let plan = RoutingPlan::from_budgets(Vec::new(), &[]);
        assert!(plan.usable.is_empty());
        assert_eq!(plan.route(Some(7), 3, 900), 0);
    }
}

/// Live loopback tests for the paths that need a real QUIC session:
/// `closed()`'s first-error-wins latch, `recv()`'s end-of-stream mapping,
/// `force_close_for_reconnect`, and the `Drop` invariant that guards the
/// observed zombie-session bug (a detached observer's `Connection` clone
/// keeping a torn-down tunnel heartbeating the exit forever).
#[cfg(test)]
mod live_tests {
    use std::time::Duration;

    use warrenguard_multihop::ExitId;

    use super::*;
    use crate::test_support::{
        spawn_loopback_multihop, spawn_loopback_multihop_migratable,
        spawn_loopback_multihop_with_transport,
    };

    /// An IPv4/UDP packet from `src`.
    fn udp_from(src: [u8; 4]) -> Vec<u8> {
        let mut pkt = vec![0u8; 28];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        pkt[20..22].copy_from_slice(&40_000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&8u16.to_be_bytes());
        pkt
    }

    /// An ICMPv6 packet from `src` to the all-routers group: from a
    /// link-local source, the router solicitation a quiet host sends.
    fn icmpv6_from(src: Ipv6Addr) -> Vec<u8> {
        let mut pkt = vec![0u8; 48];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&8u16.to_be_bytes());
        pkt[6] = 58;
        pkt[7] = 255;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&"ff02::2".parse::<Ipv6Addr>().expect("literal").octets());
        pkt[40] = 133;
        pkt
    }

    /// The one-way dead-path watch reads this count. A packet the exit refuses
    /// by design (a link-local IPv6 source, an IPv4 source other than the
    /// session's, IPv6 on a session granted none) can never be answered
    /// through the tunnel, so it is no evidence that the return path is dead.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_packets_the_exit_admits_count_as_answerable_uplink() {
        let pair = spawn_loopback_multihop(ExitId::from_bytes([0x89; 16])).await;
        let session = MultiHopBundle::new(vec![pair.client.clone()]);
        session.set_source_addresses(Ipv4Addr::new(10, 66, 0, 7), None);

        for pkt in [
            udp_from([10, 66, 0, 7]),
            udp_from([172, 17, 0, 2]),
            icmpv6_from("fe80::1".parse().expect("literal")),
            icmpv6_from("2001:db8::7".parse().expect("literal")),
        ] {
            session
                .send(&pkt)
                .await
                .expect("the session takes the packet");
        }

        assert_eq!(session.real_traffic_totals().0, 4, "every packet went out");
        assert_eq!(
            session.answerable_uplink_total(),
            1,
            "only the packet from the session's own address can be answered"
        );
    }

    /// A session nobody named its addresses to cannot tell what the exit
    /// admits, so it counts every packet, as the watch always did.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_session_without_known_addresses_counts_every_packet_as_answerable() {
        let pair = spawn_loopback_multihop(ExitId::from_bytes([0x8A; 16])).await;
        let session = MultiHopBundle::new(vec![pair.client.clone()]);

        session
            .send(&icmpv6_from("fe80::1".parse().expect("literal")))
            .await
            .expect("the session takes the packet");

        assert_eq!(session.answerable_uplink_total(), 1);
    }

    /// Only a packet the exit refuses, from a source an application could
    /// have opened a flow on, gets an answer, and only once the session's
    /// addresses are named.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stale_source_answer_covers_only_what_the_exit_refuses() {
        let pair = spawn_loopback_multihop(ExitId::from_bytes([0x8B; 16])).await;
        let session = MultiHopBundle::new(vec![pair.client.clone()]);
        let stale = udp_from([192, 168, 1, 12]);
        assert!(
            session.stale_source_answer(&stale).is_none(),
            "nothing to judge against before the addresses are named"
        );

        session.set_source_addresses(Ipv4Addr::new(10, 66, 0, 7), None);

        let answer = session
            .stale_source_answer(&stale)
            .expect("a stale source is answered");
        assert_eq!(
            &answer[16..20],
            &[192, 168, 1, 12],
            "addressed to the stale socket"
        );
        assert!(
            session
                .stale_source_answer(&udp_from([10, 66, 0, 7]))
                .is_none()
        );
        assert!(
            session
                .stale_source_answer(&icmpv6_from("fe80::1".parse().expect("literal")))
                .is_none(),
            "link-local chatter stays unanswered"
        );
    }

    #[tokio::test]
    async fn closed_resolves_once_the_peer_closes_the_connection() {
        let pair = spawn_loopback_multihop(ExitId::from_bytes([0x71; 16])).await;
        let bundle = MultiHopBundle::new(vec![pair.client.clone()]);

        pair.exit_conn
            .close(quinn::VarInt::from_u32(0x1234), b"exit closing");

        let close_err = tokio::time::timeout(Duration::from_secs(2), bundle.closed())
            .await
            .expect("closed() must resolve promptly once the peer closes");
        assert!(
            !matches!(close_err, quinn::ConnectionError::LocallyClosed),
            "a peer-initiated close must never be reported as LocallyClosed, got {close_err:?}"
        );
    }

    #[tokio::test]
    async fn carrier_primary_makes_the_bundle_refuse_a_rebind() {
        let native_pair = spawn_loopback_multihop(ExitId::from_bytes([0x78; 16])).await;
        let native = MultiHopBundle::new(vec![native_pair.client.clone()]);
        assert!(
            !native.is_over_carrier(),
            "a natively dialed bundle must report itself as migratable"
        );

        let mut carried_pair = spawn_loopback_multihop(ExitId::from_bytes([0x79; 16])).await;
        Arc::get_mut(&mut carried_pair.client)
            .expect("sole owner before the bundle clones it")
            .set_over_carrier_for_test();
        let carried = MultiHopBundle::new(vec![carried_pair.client.clone()]);
        assert!(carried.is_over_carrier());
        let fresh = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("bind a fresh loopback socket");
        assert!(
            matches!(carried.rebind(fresh), Err(RebindError::OverCarrier)),
            "the bundle must propagate the primary's carrier refusal"
        );
    }

    #[tokio::test]
    async fn carrier_primary_makes_the_bundle_refuse_a_wildcard_rebind() {
        let mut pair = spawn_loopback_multihop(ExitId::from_bytes([0x7b; 16])).await;
        Arc::get_mut(&mut pair.client)
            .expect("sole owner before the bundle clones it")
            .set_over_carrier_for_test();
        let bundle = MultiHopBundle::new(vec![pair.client.clone()]);
        assert!(
            matches!(
                bundle.rebind_wildcard(RebindPolicy::Plain),
                Err(RebindError::OverCarrier)
            ),
            "the bundle must propagate the primary's carrier refusal on the \
             policy-built rebind too"
        );
    }

    /// The close a forced reconnect writes is emitted ONCE and never
    /// retransmitted, and a UDP send on a dead interface is discarded without
    /// an error, so a leg left on the socket of the network the client just
    /// walked away from never reaches the relay: the exit keeps its downlink
    /// sender registered and black-holes that leg's share of the traffic. The
    /// bond only survives a network change if EVERY leg moves onto a socket
    /// the current route can carry.
    #[tokio::test]
    async fn rebind_wildcard_moves_every_bonded_leg_onto_a_fresh_socket() {
        let pairs = [
            spawn_loopback_multihop_migratable(ExitId::from_bytes([0x7c; 16])).await,
            spawn_loopback_multihop_migratable(ExitId::from_bytes([0x7c; 16])).await,
            spawn_loopback_multihop_migratable(ExitId::from_bytes([0x7c; 16])).await,
        ];
        let bundle = MultiHopBundle::new(pairs.iter().map(|p| p.client.clone()).collect());

        let before: Vec<_> = bundle
            .clients()
            .iter()
            .map(|c| c.local_addr().expect("a live leg has a local addr"))
            .collect();
        bundle
            .rebind_wildcard(RebindPolicy::Plain)
            .expect("a bundle of native UDP legs must accept a wildcard rebind");
        let after: Vec<_> = bundle
            .clients()
            .iter()
            .map(|c| c.local_addr().expect("every leg must still hold a socket"))
            .collect();

        for (leg, (old, new)) in before.iter().zip(&after).enumerate() {
            assert_ne!(
                old.port(),
                new.port(),
                "leg {leg} kept its old socket, so its close is written to the \
                 network that just went away"
            );
            assert!(
                new.ip().is_unspecified(),
                "leg {leg} must be wildcard-bound so the OS picks the source per packet"
            );
        }

        // The sessions must survive the swap and still deliver: the close now
        // leaves on the fresh socket, which is the whole point of the rebind.
        bundle.force_close_for_reconnect();
        for (leg, pair) in pairs.iter().enumerate() {
            let peer_view = tokio::time::timeout(Duration::from_secs(2), pair.exit_conn.closed())
                .await
                .unwrap_or_else(|_| panic!("leg {leg}'s peer must observe the close"));
            assert!(
                !matches!(peer_view, quinn::ConnectionError::TimedOut),
                "leg {leg} must deliver an explicit close over the new socket, got {peer_view:?}"
            );
        }
    }

    #[tokio::test]
    async fn a_carrier_leg_is_skipped_without_failing_the_bundle_rebind() {
        let native = spawn_loopback_multihop(ExitId::from_bytes([0x7f; 16])).await;
        let mut carried = spawn_loopback_multihop(ExitId::from_bytes([0x7f; 16])).await;
        Arc::get_mut(&mut carried.client)
            .expect("sole owner before the bundle clones it")
            .set_over_carrier_for_test();
        let bundle = MultiHopBundle::new(vec![native.client.clone(), carried.client.clone()]);

        let before: Vec<_> = bundle
            .clients()
            .iter()
            .map(|c| c.local_addr().expect("a live leg has a local addr"))
            .collect();
        bundle
            .rebind_wildcard(RebindPolicy::Plain)
            .expect("one unmigratable leg must not cost the others their rebind");
        let after: Vec<_> = bundle
            .clients()
            .iter()
            .map(|c| c.local_addr().expect("every leg must still hold a socket"))
            .collect();

        assert_ne!(
            before[0].port(),
            after[0].port(),
            "the native leg must move"
        );
        assert_eq!(
            before[1], after[1],
            "a carrier leg has no UDP socket to swap and must be left as it is"
        );
    }

    #[tokio::test]
    async fn recv_maps_end_of_stream_to_err_recv_once_every_reader_is_dead() {
        let pair = spawn_loopback_multihop(ExitId::from_bytes([0x72; 16])).await;
        let bundle = MultiHopBundle::new(vec![pair.client.clone()]);

        pair.exit_conn.close(quinn::VarInt::from_u32(0), b"bye");

        let result = tokio::time::timeout(Duration::from_secs(2), bundle.recv())
            .await
            .expect("recv() must not hang once the only session has died");
        assert!(
            matches!(result, Err(MultiHopError::Recv(_))),
            "a drained bundle must map to Err(MultiHopError::Recv(_)), got {result:?}"
        );
    }

    /// Transport config pinning a session to a fixed path MTU: MTU discovery
    /// off so the loopback cannot grow it, which is how a leg is held at
    /// Quinn's base MTU the way the 2026-08-10 black-hole detector held one.
    fn transport_pinned_to_mtu(mtu: u16) -> Arc<quinn::TransportConfig> {
        let mut cfg = quinn::TransportConfig::default();
        cfg.initial_mtu(mtu).mtu_discovery_config(None);
        Arc::new(cfg)
    }

    /// The incident, replayed on real QUIC: one leg pinned under the
    /// inner-QUIC floor beside a healthy one. The bond must publish the
    /// HEALTHY leg's budget and route a large packet to it, instead of
    /// letting the collapsed leg set an inner MTU on which no inner QUIC
    /// handshake can exist.
    #[tokio::test]
    async fn a_collapsed_leg_sets_neither_the_budget_nor_the_route() {
        let healthy = spawn_loopback_multihop_with_transport(
            ExitId::from_bytes([0x81; 16]),
            Some(transport_pinned_to_mtu(1452)),
        )
        .await;
        let collapsed = spawn_loopback_multihop_with_transport(
            ExitId::from_bytes([0x81; 16]),
            Some(transport_pinned_to_mtu(warrenguard_config::TUNNEL_MIN_MTU)),
        )
        .await;

        let healthy_budget = healthy.client.max_inner_payload();
        let collapsed_budget = collapsed.client.max_inner_payload();
        assert!(
            collapsed_budget < warrenguard_transport_core::QUIC_SAFE_INNER_MTU
                && healthy_budget >= warrenguard_transport_core::QUIC_SAFE_INNER_MTU,
            "the fixture must straddle the floor: healthy {healthy_budget}, \
             collapsed {collapsed_budget}"
        );

        let bundle = MultiHopBundle::new(vec![healthy.client.clone(), collapsed.client.clone()]);
        assert_eq!(
            bundle.max_inner_payload(),
            healthy_budget,
            "a `min` across legs would publish {collapsed_budget} here and kill inner QUIC"
        );

        // Drive every flow hash: none may land on the collapsed leg.
        let plan = bundle.routing.read().clone();
        assert_eq!(plan.usable, vec![0], "leg 1 must be quarantined");
        for hash in 0..16u64 {
            assert_eq!(plan.route(Some(hash), 0, healthy_budget), 0);
        }
    }

    /// Every connection of a bundle terminates at one exit, and `exit_id`
    /// names it: the exit a drain advisory the bundle decodes is charged to.
    #[tokio::test]
    async fn exit_id_names_the_exit_every_session_terminates_at() {
        let exit = ExitId::from_bytes([0x85; 16]);
        let primary = spawn_loopback_multihop(exit).await;
        let secondary = spawn_loopback_multihop(exit).await;
        let bundle = MultiHopBundle::new(vec![primary.client.clone(), secondary.client.clone()]);

        assert_eq!(bundle.exit_id(), exit);
    }

    /// A session knows a repeat of the drain advisory it last announced, and
    /// takes a changed one as news.
    #[tokio::test]
    async fn a_session_tells_a_repeated_drain_advisory_from_a_new_one() {
        let pair = spawn_loopback_multihop(ExitId::from_bytes([0x88; 16])).await;
        let session = MultiHopBundle::new(vec![pair.client.clone()]);
        let first = ExitDrainAdvisory {
            deadline_unix_secs: 1_800_000_000,
            reason_code: 0,
        };
        let later = ExitDrainAdvisory {
            deadline_unix_secs: 1_800_000_060,
            reason_code: 0,
        };

        assert!(session.first_sighting_of_drain(first));
        assert!(!session.first_sighting_of_drain(first));
        assert!(session.first_sighting_of_drain(later));
        assert!(!session.first_sighting_of_drain(later));
    }

    /// A late secondary to another exit is refused (its caller closes it):
    /// attached, whatever it decodes would be charged to the bundle's exit.
    #[tokio::test]
    async fn add_client_refuses_a_session_to_another_exit() {
        let exit = ExitId::from_bytes([0x86; 16]);
        let primary = spawn_loopback_multihop(exit).await;
        let foreign = spawn_loopback_multihop(ExitId::from_bytes([0x87; 16])).await;
        let sibling = spawn_loopback_multihop(exit).await;
        let bundle = MultiHopBundle::new_unsealed(vec![primary.client.clone()]);

        assert!(
            !bundle.add_client(foreign.client.clone()),
            "a session to another exit must not bond"
        );
        assert_eq!(bundle.num_connections(), 1);
        assert!(
            bundle.add_client(sibling.client.clone()),
            "a session to the same exit bonds"
        );
        assert_eq!(bundle.num_connections(), 2);
        bundle.seal();
    }

    #[tokio::test]
    #[should_panic(expected = "one exit")]
    async fn a_bundle_of_sessions_to_two_exits_is_refused() {
        let first = spawn_loopback_multihop(ExitId::from_bytes([0x88; 16])).await;
        let second = spawn_loopback_multihop(ExitId::from_bytes([0x89; 16])).await;
        let _ = MultiHopBundle::new(vec![first.client.clone(), second.client.clone()]);
    }

    /// A probe addressed to a leg must leave on THAT leg. The whole
    /// small-versus-large comparison is worthless otherwise, which is how a
    /// collapsed leg stayed invisible for six minutes on 2026-08-10.
    #[tokio::test]
    async fn send_probe_on_puts_the_packet_on_the_leg_it_was_given() {
        let a = spawn_loopback_multihop(ExitId::from_bytes([0x83; 16])).await;
        let b = spawn_loopback_multihop(ExitId::from_bytes([0x83; 16])).await;
        let bundle = MultiHopBundle::new(vec![a.client.clone(), b.client.clone()]);

        // DATAGRAM frames, not UDP packets: Quinn sends ACKs and keep-alives
        // of its own on every leg, so a UDP counter cannot tell a probe from
        // the transport's own chatter.
        let before_a = a.client.quinn_stats().frame_tx.datagram;
        let before_b = b.client.quinn_stats().frame_tx.datagram;
        const PROBES: u64 = 5;
        for _ in 0..PROBES {
            bundle
                .send_probe_on(1, &[0x45; 200])
                .expect("leg 1 accepts the probe");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;

        assert_eq!(
            a.client.quinn_stats().frame_tx.datagram,
            before_a,
            "leg 0 must not have carried a probe addressed to leg 1"
        );
        assert_eq!(
            b.client.quinn_stats().frame_tx.datagram,
            before_b + PROBES,
            "leg 1 must have carried every one of them"
        );
        assert!(
            bundle.send_probe_on(9, &[0x45; 200]).is_err(),
            "an out-of-range leg is an error, never a silent send elsewhere"
        );
    }

    #[tokio::test]
    async fn closed_is_first_error_wins_across_two_bonded_sessions() {
        let pair_a = spawn_loopback_multihop(ExitId::from_bytes([0x73; 16])).await;
        let pair_b = spawn_loopback_multihop(ExitId::from_bytes([0x73; 16])).await;
        let bundle = MultiHopBundle::new(vec![pair_a.client.clone(), pair_b.client.clone()]);

        pair_a
            .exit_conn
            .close(quinn::VarInt::from_u32(0x1111), b"a closes first");
        let first = tokio::time::timeout(Duration::from_secs(2), bundle.closed())
            .await
            .expect("closed() must resolve once session A dies");

        // Session B dying afterwards must NOT overwrite the cached reason:
        // one dead session condemns the whole bundle, and the supervisor's
        // redial reads a single, stable close cause.
        pair_b
            .exit_conn
            .close(quinn::VarInt::from_u32(0x2222), b"b closes second");
        tokio::time::sleep(Duration::from_millis(200)).await;
        let second = tokio::time::timeout(Duration::from_secs(2), bundle.closed())
            .await
            .expect("closed() must still resolve (from the cached slot)");
        assert_eq!(
            format!("{first:?}"),
            format!("{second:?}"),
            "the second observation must be the SAME cached first-error, not B's"
        );
    }

    #[tokio::test]
    async fn force_close_for_reconnect_closes_every_bonded_session() {
        let pair_a = spawn_loopback_multihop(ExitId::from_bytes([0x75; 16])).await;
        let pair_b = spawn_loopback_multihop(ExitId::from_bytes([0x75; 16])).await;
        let bundle = MultiHopBundle::new(vec![pair_a.client.clone(), pair_b.client.clone()]);

        bundle.force_close_for_reconnect();

        let close_err = tokio::time::timeout(Duration::from_secs(2), bundle.closed())
            .await
            .expect("closed() must resolve promptly after a forced reconnect close");
        assert!(
            matches!(close_err, quinn::ConnectionError::LocallyClosed),
            "a self-initiated forced-reconnect close must surface as LocallyClosed, \
             got {close_err:?}"
        );
        // Both sessions must be closed, not just whichever the reader
        // happened to observe first.
        for exit_conn in [&pair_a.exit_conn, &pair_b.exit_conn] {
            let peer_view = tokio::time::timeout(Duration::from_secs(2), exit_conn.closed())
                .await
                .expect("the exit side of EVERY bonded session must observe the close");
            assert!(
                !matches!(peer_view, quinn::ConnectionError::TimedOut),
                "must be an explicit close, not an idle timeout"
            );
        }
    }

    #[tokio::test]
    async fn drop_explicitly_closes_every_bonded_session_even_with_outstanding_clones() {
        let pair = spawn_loopback_multihop(ExitId::from_bytes([0x77; 16])).await;
        // Simulate a detached observer (e.g. the client-side path probe)
        // that holds its own `Arc<MultiHopClient>` clone independent of the
        // bundle: this is exactly the shape of the observed production bug
        // (a torn-down tunnel left zombie sessions heartbeating the exit
        // indefinitely because only the bundle's OWN Arc handles were
        // dropped, and this outstanding clone kept the connection alive).
        let outstanding_clone = pair.client.clone();
        let bundle = MultiHopBundle::new(vec![pair.client.clone()]);

        drop(bundle);

        let close_err = tokio::time::timeout(Duration::from_secs(2), pair.exit_conn.closed())
            .await
            .expect("the exit side must observe the close promptly after Drop");
        assert!(
            !matches!(close_err, quinn::ConnectionError::TimedOut),
            "Drop must EXPLICITLY close the session, not merely drop Arc handles \
             (an idle timeout here means the zombie-session bug is back), got {close_err:?}"
        );
        drop(outstanding_clone);
    }
}
