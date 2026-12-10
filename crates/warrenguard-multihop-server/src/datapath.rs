//! Per-packet datapath helpers shared by the `/v1` and `/v2` exit pumps.
//!
//! Everything here runs once (or more) per packet on a live tunnel, so the
//! cost of each item is multiplied by the node's whole packet rate. Keeping
//! them in one module means the two pumps cannot drift apart on a security
//! gate or a drop-accounting rule, and `benches/datapath.rs` can measure the
//! chain directly (see the `bench-internals` feature).
//!
//! The module is crate-private; the items inside are `pub` only so that
//! feature-gated facade can re-export them. Nothing here reaches a deployer's
//! build.

#![cfg_attr(
    not(feature = "bench-internals"),
    allow(
        unreachable_pub,
        reason = "pub so the bench-internals facade can re-export these items; without it they stay crate-private"
    )
)]

use std::collections::{HashSet, VecDeque};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use quinn::{Connection, DatagramClass, SendDatagramError};
use warrenguard_daita::daita::{DaitaEvent, DaitaMetrics, DaitaState};
use warrenguard_pump::is_daita_dummy;
use warrenguard_transport_core::PacketDevice;
use warrenguard_transport_core::ip_parse::{
    PoolRefusal, SpoofRefusal, TunnelPool, classify_destination, classify_source,
};
use warrenguard_transport_core::{
    clamp_syn_mss, downlink_frag_needed, is_tcp_syn, split_tcp_segment,
};

/// Bound on each connection's downlink channel. Full ⇒ the router drops
/// (TCP retransmits); sized for a burst without unbounded memory growth.
pub const DOWNLINK_CHANNEL_BOUND: usize = 1024;

/// Cap on the per-IP learned-flow table (canonical 5-tuple -> owning
/// downlink sender). Bounds memory when many short flows churn under one
/// sticky IP; at the cap one existing entry is evicted and that flow falls
/// back to the 5-tuple hash until its next uplink packet re-learns the
/// owner. A normal client holds far fewer than this.
pub const FLOW_TABLE_CAP_PER_IP: usize = 8192;

/// Give up on a connection's RX pump only after this many consecutive
/// TUN write failures. A single transient write error (kernel queue
/// pressure under a burst) used to kill the RX task, which cascaded
/// into a zombie connection: pumps dead, QUIC alive, every flow pinned
/// to it blackholed both ways (2026-06-11 incident, 8-flow collapse).
pub(crate) const MAX_CONSECUTIVE_TUN_WRITE_ERRORS: u32 = 10_000;

/// Extracts the destination IPv4 from a raw inner IP packet, or `None`
/// when the packet is too short or not IPv4.
pub(crate) fn dst_ipv4(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    Some(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]))
}

/// Extracts the source IPv4 from a raw inner IP packet (offset 12..16), or
/// `None` when too short or not IPv4. On the uplink the source is the
/// client's own allocated address (the anti-spoof gate has already proven
/// it), which is the slot key the downlink uses as destination.
pub(crate) fn src_ipv4(pkt: &[u8]) -> Option<Ipv4Addr> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    Some(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]))
}

/// Direction-agnostic hash of an inner packet's flow, so an uplink packet
/// (src=client, dst=peer) and its downlink reply (src=peer, dst=client)
/// map to the SAME key. It hashes `(proto, min(endpoint), max(endpoint))`
/// where an endpoint is `(ip, port)`, ordering the two endpoints so the
/// direction drops out. Returns `None` for non-TCP/UDP or malformed
/// packets (the caller then falls back to the plain 5-tuple hash).
///
/// This is the key under which the exit learns, from the uplink, which
/// bonded connection owns a flow, so the downlink returns to the same
/// session instead of being split by a blind hash across every session
/// that happens to share one sticky IP.
#[must_use]
pub fn canonical_flow_key(pkt: &[u8]) -> Option<u64> {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x100_0000_01b3;
    let first = *pkt.first()?;
    let mut h: u64 = FNV_OFFSET;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
    };
    match first >> 4 {
        4 => {
            if pkt.len() < 24 {
                return None;
            }
            let ihl = (first & 0x0f) as usize * 4;
            if ihl < 20 || pkt.len() < ihl + 4 {
                return None;
            }
            let proto = pkt[9];
            if proto != 6 && proto != 17 {
                return None;
            }
            let mut a = [0u8; 6];
            a[..4].copy_from_slice(&pkt[12..16]);
            a[4..].copy_from_slice(&pkt[ihl..ihl + 2]);
            let mut b = [0u8; 6];
            b[..4].copy_from_slice(&pkt[16..20]);
            b[4..].copy_from_slice(&pkt[ihl + 2..ihl + 4]);
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            feed(&[proto]);
            feed(&lo);
            feed(&hi);
            Some(h)
        }
        6 => {
            if pkt.len() < 44 {
                return None;
            }
            let next = pkt[6];
            if next != 6 && next != 17 {
                return None;
            }
            let mut a = [0u8; 18];
            a[..16].copy_from_slice(&pkt[8..24]);
            a[16..].copy_from_slice(&pkt[40..42]);
            let mut b = [0u8; 18];
            b[..16].copy_from_slice(&pkt[24..40]);
            b[16..].copy_from_slice(&pkt[42..44]);
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            feed(&[next]);
            feed(&lo);
            feed(&hi);
            Some(h)
        }
        _ => None,
    }
}

/// Process-wide count of downlink packets tail-dropped by the over-read
/// backpressure gate. Kept observable (rate-limited log) so the early-drop
/// volume can be A/B-compared against the fork's CoDel `dropped_overflow`
/// stat when tuning `WARREN_EXIT_OVERREAD_GATE`.
pub(crate) static OVERREAD_GATE_DROPS: AtomicU64 = AtomicU64::new(0);

/// Fallback MTU when the peer has not yet advertised a datagram frame size
/// (`max_datagram_size()` is `None`): the Warren tunnel floor.
pub(crate) const OVERREAD_GATE_FALLBACK_MTU: usize = 1280;

/// Exit downlink over-read backpressure: `true` when this packet must be
/// tail-dropped because `conn`'s datagram send buffer is within `gate_mtus`
/// MTUs of full.
///
/// With N multi-queue TUN readers feeding one client's single QUIC connection,
/// the aggregate read rate can far exceed the connection's BBR-limited drain
/// rate. The excess piles into the datagram send buffer until the fork's CoDel
/// head-drops (and `send_datagram`'s overflow drops) the OLDEST in-flight
/// datagrams, which is exactly what the inner TCP is waiting to ACK, spiking
/// its retransmits. Dropping the NEWEST packet at the reader keeps the standing
/// queue shallow, so inner-TCP RTT and loss recovery stay fast.
///
/// `datagram_send_buffer_space()` is relative to the LIVE (BDP-adaptive) buffer
/// limit, so a small MTU-multiple low-water stays correct as fork.11 shrinks
/// the buffer toward the path BDP (no fixed-16-MiB constant). `gate_mtus == 0`
/// disables the gate; when the buffer has room it is a no-op, so the gate can
/// only ever reduce occupancy.
pub(crate) fn overread_gate_should_drop(conn: &Connection, gate_mtus: usize) -> bool {
    if gate_mtus == 0 {
        return false;
    }
    let mtu = conn
        .max_datagram_size()
        .unwrap_or(OVERREAD_GATE_FALLBACK_MTU);
    if !overread_should_drop(conn.datagram_send_buffer_space(), mtu, gate_mtus) {
        return false;
    }
    let n = OVERREAD_GATE_DROPS.fetch_add(1, Ordering::Relaxed);
    if n.is_multiple_of(50_000) {
        tracing::debug!(
            total_drops = n + 1,
            "exit downlink over-read gate: tail-drop (rate-limited log)"
        );
    }
    true
}

/// Pure over-read decision: drop when fewer than `gate_mtus` MTUs of buffer
/// `space` remain. `gate_mtus == 0` disables the gate. The threshold scales
/// with `mtu` (the connection's live datagram size), so it stays relative to
/// the BDP-adaptive buffer rather than a fixed byte constant. Split out from
/// the connection read so the boundary/relative-keying logic is unit-testable
/// without a live QUIC connection.
pub(crate) fn overread_should_drop(space: usize, mtu: usize, gate_mtus: usize) -> bool {
    if gate_mtus == 0 {
        return false;
    }
    space < gate_mtus.saturating_mul(mtu)
}

/// This node's live inner-packet budget for one multihop connection: its
/// current QUIC datagram budget minus the wire overhead of the frame format
/// this session speaks ([`MULTIHOP_FRAME_MAX_OVERHEAD`] for `/v1`,
/// `MULTIHOP_FRAME_V2_DATA_MAX_OVERHEAD` for `/v2`). Saturates instead of
/// wrapping when the path MTU cannot even carry the frame overhead, and falls
/// back to `u16::MAX` (no clamp) before the connection has negotiated a size.
///
/// A `/v2` DATA frame carries an EMPTY `pq_ct` (the 1088-byte ML-KEM
/// ciphertext rides only the dedicated bootstrap frame), so its overhead is
/// the DATA bound, not the ~1 KB-larger setup bound: subtracting the latter
/// starved a 1452-byte path to a ~240-byte budget, so every real downlink
/// packet exceeded it and was reflected as frag-needed rather than sealed, a
/// silent data black-hole while the tunnel stayed Connected.
#[must_use]
pub fn inner_budget(max_datagram_size: Option<usize>, frame_overhead: usize) -> u16 {
    u16::try_from(
        max_datagram_size
            .unwrap_or(usize::from(u16::MAX))
            .saturating_sub(frame_overhead),
    )
    .unwrap_or(u16::MAX)
}

/// Rewrites the MSS option of a SYN/SYN-ACK down to `budget`, logging the
/// change. A no-op, silently, when [`clamp_syn_mss`] finds the packet
/// already fits or carries no MSS option.
pub(crate) fn clamp_mss_logged(packet: &mut [u8], budget: u16) {
    if let Some((old, new)) = clamp_syn_mss(packet, budget) {
        tracing::debug!(
            old,
            new,
            budget,
            "exit clamped inner TCP MSS to node budget"
        );
    }
}

/// Uplink SYN clamp (client -> exit -> TUN). The [`is_tcp_syn`] pre-filter
/// means the live-budget lookup (a `Connection` state read) is only paid on
/// the rare packets that could actually be rewritten, not on every uplink
/// packet. The MSS a peer announces governs the segments the OTHER side
/// will emit back through this node, so clamping it here caps what any
/// origin server ever sends down through this exit's own transmit budget,
/// healing pre-existing clients with no app update since the clamp lives
/// entirely on the exit (2026-07-15 SNCF incident: a reduced-MTU underlay
/// silently blackholed full-MSS downlink segments while the tunnel stayed
/// Connected).
pub(crate) fn clamp_uplink_syn(packet: &mut [u8], conn: &Connection, frame_overhead: usize) {
    if !is_tcp_syn(packet) {
        return;
    }
    clamp_mss_logged(
        packet,
        inner_budget(conn.max_datagram_size(), frame_overhead),
    );
}

/// Downlink adaptation (TUN -> exit -> client) of a packet about to be
/// sealed, given the live `budget` ([`inner_budget`]). Clamps an outgoing
/// SYN-ACK's MSS the same way as [`clamp_uplink_syn`] (always small enough
/// afterward on its own: a SYN carries no payload). Any other packet that
/// still exceeds `budget` cannot be sealed/sent as-is: `Some` is the RFC
/// 1191/4443 fragmentation-needed reply to reflect into the TUN so the
/// origin server's own PMTUD shrinks its segments within one RTT instead of
/// the exit dropping them silently forever; `None` means seal and send
/// unchanged.
#[must_use]
pub fn adapt_inner_for_budget(packet: &mut [u8], budget: u16) -> Option<Vec<u8>> {
    if is_tcp_syn(packet) {
        clamp_mss_logged(packet, budget);
        return None;
    }
    if packet.len() <= usize::from(budget) {
        return None;
    }
    downlink_frag_needed(packet, budget)
}

/// Counter whose rate-limited log fires on the first hit and then every
/// `every`-th, so a pathological condition is visible immediately and then
/// stays bounded. Every drop/error class on the datapath is counted this way:
/// a per-packet log would itself become the outage under load.
pub(crate) struct RateLimited {
    count: u64,
    every: u64,
}

impl RateLimited {
    pub(crate) const fn new(every: u64) -> Self {
        Self { count: 0, every }
    }

    /// Records one hit and reports whether it should be logged.
    pub(crate) fn hit(&mut self) -> bool {
        self.count += 1;
        self.count == 1 || self.count.is_multiple_of(self.every)
    }

    pub(crate) const fn count(&self) -> u64 {
        self.count
    }
}

/// The downlink's over-budget counters, one per outcome. A dropped packet
/// loses data and is logged every 64. A cut segment is delivered, and a
/// sender that ignores the frag-needed has every segment cut while the
/// budget sits at the floor, so the cut logs on the scale of the other
/// per-packet classes.
pub(crate) struct OverBudget {
    pub(crate) dropped: RateLimited,
    pub(crate) cut: RateLimited,
}

impl OverBudget {
    pub(crate) const fn new() -> Self {
        Self {
            dropped: RateLimited::new(64),
            cut: RateLimited::new(10_000),
        }
    }
}

/// How long the exit stays silent about a flow after reflecting an error
/// about it. One error is all a sender needs, and the packets of that flow
/// already in flight when the budget dropped follow the first within
/// milliseconds. A sender the error never reached sends its packet again no
/// sooner than its retransmission timer (200 ms at the least on Linux), and
/// is answered again.
const REFLECTION_REPEAT: Duration = Duration::from_millis(100);

/// Errors one connection's downlink may reflect in each one-second window, all
/// flows together. The windows are fixed, so up to twice that may leave within
/// a second that straddles two of them.
const REFLECTIONS_PER_SECOND: u32 = 64;

/// Bounds the frag-needed errors one connection's downlink reflects toward the
/// origin servers: one per flow and [`REFLECTION_REPEAT`], under
/// [`REFLECTIONS_PER_SECOND`] for the connection. Each error answers a larger
/// packet the exit received, so the gate bounds a burst, never an
/// amplification. When the budget drops under a
/// bulk download every packet in flight is over it at once, several hundred
/// of them, and an error for each would be a burst of ICMP at one server that
/// tells it nothing after the first.
pub(crate) struct ReflectionGate {
    /// Flows answered within the last [`REFLECTION_REPEAT`], and when. The
    /// ceiling bounds its length to two windows' worth.
    recent: Vec<(u64, Instant)>,
    second_started: Option<Instant>,
    in_this_second: u32,
    sent: u64,
}

impl ReflectionGate {
    pub(crate) const fn new() -> Self {
        Self {
            recent: Vec::new(),
            second_started: None,
            in_this_second: 0,
            sent: 0,
        }
    }

    /// Whether an error about `dropped` may leave at `now`, counting it as
    /// sent when it may.
    pub(crate) fn admits(&mut self, dropped: &[u8], now: Instant) -> bool {
        let flow = reflection_flow(dropped);
        self.recent
            .retain(|(_, at)| now.saturating_duration_since(*at) < REFLECTION_REPEAT);
        if self.recent.iter().any(|(answered, _)| *answered == flow) {
            return false;
        }
        if self
            .second_started
            .is_none_or(|start| now.saturating_duration_since(start) >= Duration::from_secs(1))
        {
            self.second_started = Some(now);
            self.in_this_second = 0;
        }
        if self.in_this_second >= REFLECTIONS_PER_SECOND {
            return false;
        }
        self.in_this_second += 1;
        self.sent += 1;
        self.recent.push((flow, now));
        true
    }

    /// Errors reflected so far.
    pub(crate) const fn sent(&self) -> u64 {
        self.sent
    }
}

/// The flow an error about `dropped` is counted against: its ports when it
/// carries some, else its protocol and two addresses, so that two port-less
/// exchanges (ICMP echo, ESP, GRE) do not wait on each other.
fn reflection_flow(dropped: &[u8]) -> u64 {
    use std::hash::{Hash, Hasher};
    canonical_flow_key(dropped).unwrap_or_else(|| {
        let (protocol, addresses) = match dropped.first().map(|b| b >> 4) {
            Some(4) => (dropped.get(9), dropped.get(12..20)),
            Some(6) => (dropped.get(6), dropped.get(8..40)),
            _ => (None, None),
        };
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (protocol, addresses).hash(&mut hasher);
        hasher.finish()
    })
}

/// The anchor registration a main session sent as an uplink datagram.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct AnchorRequestFrame {
    pub(crate) sealed_anchor: warrenguard_multihop::RouteBlob,
    pub(crate) session_token: Option<Box<warrenguard_wire::SessionToken>>,
}

impl From<warrenguard_multihop::RouteAnchorRequestV2> for AnchorRequestFrame {
    fn from(request: warrenguard_multihop::RouteAnchorRequestV2) -> Self {
        Self {
            sealed_anchor: warrenguard_multihop::RouteBlob::V2(request.sealed_anchor),
            session_token: request.session_token.map(Box::new),
        }
    }
}

/// What an authenticated uplink datagram turned out to be, once it has
/// cleared decode, exit-id, session lookup, AEAD open and anti-replay.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum UplinkKind {
    /// A real inner IP packet: forward it, subject to the gates that follow.
    Packet,
    /// A control message on the DATA path. Dropped by design: the setup
    /// stream carries the real control plane, and `0xC0` is not a valid IP
    /// version nibble.
    ControlFrame,
    /// A `RouteAnchorRequest`: never forwarded either, but handed to the
    /// session's anchor handler.
    AnchorRequest(Box<AnchorRequestFrame>),
    /// A `RouteAnchorRequestPart`: one part of a route admission `v2`
    /// anchor registration, handed to the session's anchor handler, which
    /// puts the parts back together.
    AnchorRequestPart {
        /// The registration the part belongs to.
        request_id: u16,
        /// The part's place.
        index: u8,
        /// How many parts the registration has.
        count: u8,
        /// The part's bytes.
        bytes: Vec<u8>,
    },
    /// A `LeaseRefresh`: never forwarded, handed to the session's lease
    /// handler with the token it carries, if any. Every other control frame
    /// is dropped.
    LeaseRefresh(Option<Box<warrenguard_wire::SessionToken>>),
    /// A `SessionRekey`: never forwarded, handed to the connection's binding,
    /// which accepts the key it names for the epoch it names when the
    /// connection is bound.
    SessionRekey {
        /// The key of the announced epoch.
        new_encapsulated_key: warrenguard_multihop::EncapsulatedKeyBytes,
        /// The announced epoch.
        new_epoch: u32,
    },
    /// DAITA cover traffic. Dropped by design, before the TUN.
    DaitaDummy,
}

/// Classifies an authenticated uplink datagram. Shared by the `/v1` and
/// `/v2` pumps so a class cannot exist on one and not the other: until
/// 2026-08-02 only `/v1` recognised cover traffic, so every dummy a `/v2`
/// client sent fell through to the anti-spoof gate and was counted (and
/// logged) as a spoofed source. That reads as an attack, and it was our own
/// defense, on the datapath the whole fleet serves.
pub(crate) fn classify_uplink(plaintext: &[u8]) -> UplinkKind {
    match warrenguard_multihop::try_decode_control(plaintext) {
        Ok(None) => {}
        Ok(Some(warrenguard_multihop::WarrenControlMessage::RouteAnchorRequest {
            sealed_anchor,
            session_token,
        })) => {
            return UplinkKind::AnchorRequest(Box::new(AnchorRequestFrame {
                sealed_anchor: warrenguard_multihop::RouteBlob::V1(sealed_anchor),
                session_token,
            }));
        }
        Ok(Some(warrenguard_multihop::WarrenControlMessage::RouteAnchorRequestPart {
            request_id,
            index,
            count,
            bytes,
        })) => {
            return UplinkKind::AnchorRequestPart {
                request_id,
                index,
                count,
                bytes,
            };
        }
        Ok(Some(warrenguard_multihop::WarrenControlMessage::LeaseRefresh { session_token })) => {
            return UplinkKind::LeaseRefresh(session_token);
        }
        Ok(Some(warrenguard_multihop::WarrenControlMessage::SessionRekey {
            new_encapsulated_key,
            new_epoch,
        })) => {
            return UplinkKind::SessionRekey {
                new_encapsulated_key,
                new_epoch,
            };
        }
        Ok(Some(_)) => return UplinkKind::ControlFrame,
        Err(e) => {
            tracing::debug!(error = %e, "rx_task control-message decode failed; dropping frame");
            return UplinkKind::ControlFrame;
        }
    }
    if is_daita_dummy(plaintext) {
        return UplinkKind::DaitaDummy;
    }
    UplinkKind::Packet
}

/// What a TUN write did, so the caller can both account for it and decide
/// whether the pump can keep going.
#[derive(PartialEq, Eq)]
pub(crate) enum TunWrite {
    /// The packet reached the device.
    Wrote,
    /// A transient error swallowed this packet; keep pumping.
    Dropped,
    /// An unbroken run of write errors hit the cap: the device is not coming
    /// back, so the pump must end and let the connection be torn down rather
    /// than black-hole every packet in silence.
    Fatal,
}

/// Uplink writer owning the consecutive-error backoff shared by every pump.
/// A single success resets the run, so an occasional transient error never
/// accumulates toward the cap.
pub(crate) struct TunWriter<T> {
    pub(crate) tun: T,
    pub(crate) consecutive_errors: u32,
    pub(crate) errors: RateLimited,
    pub(crate) label: &'static str,
}

impl<T: PacketDevice> TunWriter<T> {
    pub(crate) fn new(tun: T, label: &'static str) -> Self {
        Self {
            tun,
            consecutive_errors: 0,
            errors: RateLimited::new(1_000),
            label,
        }
    }

    pub(crate) async fn write(&mut self, packet: &[u8]) -> TunWrite {
        match self.tun.send(packet).await {
            Ok(()) => {
                self.consecutive_errors = 0;
                TunWrite::Wrote
            }
            Err(e) => {
                self.consecutive_errors += 1;
                if self.errors.hit() {
                    tracing::warn!(
                        error = %e,
                        consecutive = self.consecutive_errors,
                        pump = self.label,
                        "rx_task: transient TUN write error, dropping packet"
                    );
                }
                if self.consecutive_errors >= MAX_CONSECUTIVE_TUN_WRITE_ERRORS {
                    TunWrite::Fatal
                } else {
                    TunWrite::Dropped
                }
            }
        }
    }
}

/// One connection's refusals, split by the class of packet that caused
/// them. `spoofed_source` on its own could not separate the impersonation
/// the gate exists for from a client's own link-local stack chatter, and a
/// rate-limited WARN printed the same single line for both, so a universal
/// benign class read as an attack for months (2026-08-02).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SpoofTally {
    pub(crate) malformed: u64,
    pub(crate) v4_mismatch: u64,
    pub(crate) v6_link_local: u64,
    pub(crate) v6_unallocated: u64,
    pub(crate) v6_mismatch: u64,
}

impl SpoofTally {
    /// Every refusal, whatever its class: the quantity the node-wide
    /// `spoofed_source` series carries.
    pub(crate) const fn total(&self) -> u64 {
        self.malformed
            + self.v4_mismatch
            + self.v6_link_local
            + self.v6_unallocated
            + self.v6_mismatch
    }

    /// Records one refusal and returns that class's running count.
    fn bump(&mut self, refusal: SpoofRefusal) -> u64 {
        let slot = match refusal {
            SpoofRefusal::Malformed => &mut self.malformed,
            SpoofRefusal::V4Mismatch => &mut self.v4_mismatch,
            SpoofRefusal::V6LinkLocal => &mut self.v6_link_local,
            SpoofRefusal::V6Unallocated => &mut self.v6_unallocated,
            SpoofRefusal::V6Mismatch => &mut self.v6_mismatch,
        };
        *slot += 1;
        *slot
    }

    /// The class names, in the order [`Self::as_array`] reports them. Shared
    /// with the metric labels so an exposition cannot drift from the gate.
    pub(crate) const CLASSES: [&'static str; 5] = [
        "malformed",
        "v4_mismatch",
        "v6_link_local",
        "v6_unallocated",
        "v6_mismatch",
    ];

    pub(crate) const fn as_array(&self) -> [u64; 5] {
        [
            self.malformed,
            self.v4_mismatch,
            self.v6_link_local,
            self.v6_unallocated,
            self.v6_mismatch,
        ]
    }
}

/// The label a refusal is reported under, in a log and in a metric.
pub(crate) const fn refusal_class(refusal: SpoofRefusal) -> &'static str {
    match refusal {
        SpoofRefusal::Malformed => SpoofTally::CLASSES[0],
        SpoofRefusal::V4Mismatch => SpoofTally::CLASSES[1],
        SpoofRefusal::V6LinkLocal => SpoofTally::CLASSES[2],
        SpoofRefusal::V6Unallocated => SpoofTally::CLASSES[3],
        SpoofRefusal::V6Mismatch => SpoofTally::CLASSES[4],
    }
}

/// Inner-source anti-spoof gate: a decrypted uplink packet may only carry the
/// address this connection was assigned. Load-bearing authorization, which is
/// why the v4 address is not optional: setup refuses any session it could not
/// assign one to, so the gate is armed for every served connection.
///
/// No-log discipline: the refusal CLASS, the version nibble, the packet
/// length and a count are reported. The address that failed to match, in
/// either direction, never is.
pub struct SpoofGate {
    pub(crate) v4: Ipv4Addr,
    pub(crate) v6: Option<Ipv6Addr>,
    pub(crate) tally: SpoofTally,
    /// One rate limiter per class, so the FIRST refusal of each class is
    /// always logged. A single shared limiter fired on the first refusal of
    /// any class and then hid every other class behind it.
    pub(crate) logs: [RateLimited; 5],
    pub(crate) label: &'static str,
}

impl SpoofGate {
    /// Arm the gate on the address this connection was assigned. `v6` is the
    /// dual-stack counterpart, absent on a v4-only session.
    #[must_use]
    pub fn new(v4: Ipv4Addr, v6: Option<Ipv6Addr>, label: &'static str) -> Self {
        Self {
            v4,
            v6,
            tally: SpoofTally::default(),
            logs: [const { RateLimited::new(10_000) }; 5],
            label,
        }
    }

    /// `false` when the packet must be dropped, counting the rejection under
    /// its class.
    pub fn admits(&mut self, plaintext: &[u8]) -> bool {
        let Some(refusal) = classify_source(plaintext, self.v4, self.v6) else {
            return true;
        };
        let class = refusal_class(refusal);
        let drops = self.tally.bump(refusal);
        if self.logs[Self::slot(refusal)].hit() {
            tracing::warn!(
                refusal = class,
                version = plaintext.first().map_or(0, |b| b >> 4),
                len = plaintext.len(),
                drops,
                pump = self.label,
                "rx_task: dropped an uplink packet whose inner source the gate could not match"
            );
        }
        false
    }

    const fn slot(refusal: SpoofRefusal) -> usize {
        match refusal {
            SpoofRefusal::Malformed => 0,
            SpoofRefusal::V4Mismatch => 1,
            SpoofRefusal::V6LinkLocal => 2,
            SpoofRefusal::V6Unallocated => 3,
            SpoofRefusal::V6Mismatch => 4,
        }
    }

    pub(crate) const fn tally(&self) -> SpoofTally {
        self.tally
    }
}

/// Inner-destination policy gate: a decrypted uplink packet may not be
/// addressed into the exit's own client pool, the gateway address excepted.
///
/// Defence in depth above the exit's nftables rule, which is what actually
/// forwards or drops a tunnel-to-tunnel packet. The kernel rule was missing
/// for months and nothing on our side of the wire noticed, because nothing
/// on our side looked at the destination at all
/// (`incidents/2026-08-16-two-sessions-on-one-exit-reach-each-other-s-pool-addresses.md`).
/// With this gate armed, an exit whose ruleset is wrong, missing or replaced
/// still keeps two sessions off each other's assigned addresses, and the
/// refusal is counted where an operator can see it rather than being
/// invisible in a firewall counter nobody scrapes. It covers the ALLOCATOR's
/// pool rather than the whole on-link subnet; see [`classify_destination`]
/// for what that leaves to the kernel rule.
///
/// No-log discipline: the refusal CLASS, the packet length and a count are
/// reported. Neither the destination that failed the policy nor the pool it
/// fell in ever is.
pub struct PoolGate {
    pub(crate) pool: TunnelPool,
    pub(crate) drops: u64,
    /// One rate limiter per class, same rationale as [`SpoofGate`]: a
    /// shared one hides every class behind the first that fires.
    pub(crate) logs: [RateLimited; 3],
    pub(crate) label: &'static str,
}

impl PoolGate {
    /// Arm the gate on the pool this exit allocates its clients from.
    #[must_use]
    pub fn new(pool: TunnelPool, label: &'static str) -> Self {
        Self {
            pool,
            drops: 0,
            logs: [const { RateLimited::new(10_000) }; 3],
            label,
        }
    }

    /// `false` when the packet must be dropped, counting the refusal.
    pub fn admits(&mut self, plaintext: &[u8]) -> bool {
        let Some(refusal) = classify_destination(plaintext, &self.pool) else {
            return true;
        };
        self.drops += 1;
        let (class, slot) = match refusal {
            PoolRefusal::V4Peer => ("v4_peer", 0),
            PoolRefusal::V6Peer => ("v6_peer", 1),
            PoolRefusal::NonGlobal => ("non_global", 2),
        };
        if self.logs[slot].hit() {
            tracing::warn!(
                refusal = class,
                len = plaintext.len(),
                drops = self.drops,
                pump = self.label,
                "rx_task: dropped an uplink packet addressed into the exit's own pool or off the public internet"
            );
        }
        false
    }

    /// Every refusal this gate has counted: the quantity the node-wide
    /// `pool_destination` series carries.
    pub(crate) const fn drops(&self) -> u64 {
        self.drops
    }
}

/// Lock-free per-connection memo of the flows already announced to the
/// downlink router. The owner of a flow is set once (first-writer-wins), so
/// the router lock is only ever taken on a flow's FIRST uplink packet, never
/// on the bulk data that follows. Cleared coarsely at the cap, and whenever
/// the address's relearn generation moves (a predecessor on the address was
/// replaced, so a flow it had learned must go to whoever carries it now).
#[derive(Default)]
pub struct FlowNoter(pub(crate) HashSet<u64>, Option<Relearn>);

/// The relearn generation a [`FlowNoter`] follows, and the value it last saw.
struct Relearn {
    generation: Arc<AtomicU64>,
    seen: u64,
}

impl FlowNoter {
    /// An empty memo that forgets what it announced whenever `relearn`
    /// moves.
    #[must_use]
    pub fn with_relearn(relearn: Arc<AtomicU64>) -> Self {
        let seen = relearn.load(Ordering::Relaxed);
        Self(
            HashSet::new(),
            Some(Relearn {
                generation: relearn,
                seen,
            }),
        )
    }

    /// `true` when this is the first packet of its flow, so the caller must
    /// take the router lock to record the downlink owner. `false` on the
    /// memoized steady state and on packets that carry no flow key.
    pub fn is_first_of_flow(&mut self, plaintext: &[u8]) -> bool {
        let Some(fk) = canonical_flow_key(plaintext) else {
            return false;
        };
        if let Some(relearn) = self.1.as_mut() {
            let now = relearn.generation.load(Ordering::Relaxed);
            if now != relearn.seen {
                relearn.seen = now;
                self.0.clear();
            }
        }
        if self.0.len() >= FLOW_TABLE_CAP_PER_IP {
            self.0.clear();
        }
        self.0.insert(fk)
    }
}

/// How many datagrams an rx pump handles between clock reads for its periodic
/// report. Cheap enough to be invisible at line rate while still reporting
/// every few seconds on a lightly-loaded connection.
pub(crate) const RX_REPORT_CHECK_EVERY: u64 = 64;

/// One pump's tally of what it did with every datagram it read. Plain
/// `u64`, never atomics: a datagram must not pay for shared state, so the
/// node-wide view is built by folding these deltas into
/// [`crate::metrics::UplinkMetrics`] on the report cadence instead.
///
/// The fields are exhaustive by construction: a datagram counted in
/// `datagrams` either ends in `to_tun` or in exactly one of the drop
/// fields. Adding a gate to a pump without adding its counter here breaks
/// that, and `the_breakdown_accounts_for_every_datagram_that_was_not_forwarded`
/// is what says so.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RxCounters {
    /// Everything read off the connection, whatever became of it.
    pub(crate) datagrams: u64,
    /// Datagrams that cleared decode, exit-id, session lookup, AEAD open and
    /// anti-replay: this client's actual uplink, as opposed to everything a
    /// public UDP endpoint receives.
    pub(crate) opened: u64,
    /// Written to the TUN device.
    pub(crate) to_tun: u64,
    pub(crate) decode_errs: u64,
    pub(crate) exit_id_mismatches: u64,
    pub(crate) session_errs: u64,
    /// The share of `session_errs` whose frame named this connection's own
    /// session, the one it was set up with or last authenticated under. Only
    /// an eviction under the live connection produces it.
    pub(crate) session_evicted: u64,
    pub(crate) open_errs: u64,
    pub(crate) replays: u64,
    pub(crate) control_frames: u64,
    pub(crate) dummies: u64,
    /// Mirror of the spoof gate's own tally (the gate owns the rate-limited
    /// log, this side owns the accounting). Its total is the `spoofed_source`
    /// drop reason, so the classes sum to that series by construction.
    pub(crate) spoof: SpoofTally,
    /// Refused by the destination gate: addressed into the exit's own
    /// client pool. Its own reason rather than a spoof class, because a
    /// client claiming an address it was not given and a client aiming at
    /// a neighbour are different facts.
    pub(crate) pool_drops: u64,
    pub(crate) rate_drops: u64,
    /// The TUN write itself failed and swallowed the packet.
    pub(crate) tun_write_errs: u64,
}

/// Per-connection rx counters, reported every [`RX_REPORT_INTERVAL`] so a
/// silent drop class (decode, exit_id, session, open, replay, spoof) is
/// diagnosable from production logs without per-packet spam. Counters only, no
/// identity material.
pub(crate) struct RxReport {
    /// Last spoof-gate tally seen, mirrored here so the end-of-pump verdict
    /// can name every refusal class without borrowing the gate back.
    pub(crate) spoof: SpoofTally,
    pub(crate) datagrams: u64,
    /// Datagrams that cleared decode, exit-id, session lookup, AEAD open and
    /// anti-replay: this client's actual uplink, as opposed to everything a
    /// public UDP endpoint receives.
    pub(crate) opened: u64,
    pub(crate) decode_errs: u64,
    pub(crate) exit_id_mismatches: u64,
    pub(crate) session_errs: u64,
    /// See [`RxCounters::session_evicted`].
    pub(crate) session_evicted: u64,
    pub(crate) open_errs: u64,
    pub(crate) dummies: u64,
    pub(crate) control_frames: u64,
    pub(crate) to_tun: u64,
    pub(crate) replays: u64,
    pub(crate) pool_drops: u64,
    pub(crate) rate_drops: u64,
    pub(crate) tun_write_errs: u64,
    /// The share of `session_errs` a bound connection dropped because the
    /// frame's key was not one the client authorized (doc 116). Reported in
    /// the pump's own line only: node-wide it is a session miss.
    pub(crate) unbound_keys: u64,
    /// What this pump has already folded into the node-wide block, so a
    /// publication carries the delta and the node counters stay monotonic.
    pub(crate) published: RxCounters,
    pub(crate) last_report: Instant,
    pub(crate) label: &'static str,
}

/// Cadence of the rx pump's structured counter report.
pub(crate) const RX_REPORT_INTERVAL: Duration = Duration::from_secs(5);

impl RxReport {
    pub(crate) fn new(label: &'static str) -> Self {
        Self {
            spoof: SpoofTally::default(),
            datagrams: 0,
            opened: 0,
            decode_errs: 0,
            exit_id_mismatches: 0,
            session_errs: 0,
            session_evicted: 0,
            open_errs: 0,
            dummies: 0,
            control_frames: 0,
            to_tun: 0,
            replays: 0,
            pool_drops: 0,
            rate_drops: 0,
            tun_write_errs: 0,
            unbound_keys: 0,
            published: RxCounters::default(),
            last_report: Instant::now(),
            label,
        }
    }

    /// This pump's current reading, the shape the node-wide block folds.
    pub(crate) const fn counters(&self) -> RxCounters {
        RxCounters {
            datagrams: self.datagrams,
            opened: self.opened,
            to_tun: self.to_tun,
            decode_errs: self.decode_errs,
            exit_id_mismatches: self.exit_id_mismatches,
            session_errs: self.session_errs,
            session_evicted: self.session_evicted,
            open_errs: self.open_errs,
            replays: self.replays,
            control_frames: self.control_frames,
            dummies: self.dummies,
            spoof: self.spoof,
            pool_drops: self.pool_drops,
            rate_drops: self.rate_drops,
            tun_write_errs: self.tun_write_errs,
        }
    }

    /// Fold everything counted since the last publication into `sink`, and
    /// remember the watermark. Never called per datagram: see the cost note
    /// on [`crate::metrics`].
    pub(crate) fn publish_into(&mut self, sink: &crate::metrics::UplinkMetrics) {
        let now = self.counters();
        sink.fold(&now, &self.published);
        self.published = now;
    }

    /// [`Self::publish_into`] the node's own block.
    pub(crate) fn publish(&mut self) {
        self.publish_into(crate::metrics::uplink_metrics());
    }

    /// Emit the report when the interval has elapsed, and publish the pump's
    /// progress to the node-wide counters on the same cadence. The clock is
    /// only read once per [`RX_REPORT_CHECK_EVERY`] datagrams so the
    /// per-packet cost is a counter test, not a `clock_gettime`.
    pub(crate) fn maybe_emit(&mut self, spoof: SpoofTally) {
        self.spoof = spoof;
        if !self.datagrams.is_multiple_of(RX_REPORT_CHECK_EVERY)
            || self.last_report.elapsed() < RX_REPORT_INTERVAL
        {
            return;
        }
        self.publish();
        tracing::debug!(
            datagrams = self.datagrams,
            decode_errs = self.decode_errs,
            exit_id_mismatches = self.exit_id_mismatches,
            session_errs = self.session_errs,
            session_evicted = self.session_evicted,
            unbound_keys = self.unbound_keys,
            open_errs = self.open_errs,
            dummies = self.dummies,
            control_frames = self.control_frames,
            to_tun = self.to_tun,
            replays = self.replays,
            pool_drops = self.pool_drops,
            rate_drops = self.rate_drops,
            tun_write_errs = self.tun_write_errs,
            spoofed_drops = spoof.total(),
            spoofed_v4_mismatch = spoof.v4_mismatch,
            spoofed_v6_link_local = spoof.v6_link_local,
            spoofed_v6_unallocated = spoof.v6_unallocated,
            spoofed_v6_mismatch = spoof.v6_mismatch,
            spoofed_malformed = spoof.malformed,
            pump = self.label,
            "rx_task report"
        );
        self.last_report = Instant::now();
    }

    /// Whether this pump black-holed its peer's uplink: real datagrams
    /// arrived and not one of them reached the TUN. DAITA dummies and
    /// control frames are excluded, they are dropped by design.
    ///
    /// Every uplink drop class is rate-limited to its first occurrence, so a
    /// session whose ENTIRE uplink is discarded prints the same single line
    /// as one that dropped one stray in-flight packet. That ambiguity is
    /// what made a 2026-08-02 exit black-hole undiagnosable from the logs.
    ///
    /// A frame that missed the connection's own evicted session never opens,
    /// yet it was this client's uplink all the same, so it counts too.
    pub(crate) const fn is_uplink_blackhole(&self) -> bool {
        self.to_tun == 0
            && (self.opened > self.dummies + self.control_frames || self.session_evicted > 0)
    }
}

impl Drop for RxReport {
    /// Final verdict of a finished rx pump. A pump that delivered nothing is
    /// named as such, loudly and with the drop breakdown that says which
    /// gate ate the traffic; anything else stays at debug.
    ///
    /// Publishing here is what makes a short session count at all: a probe
    /// or a failed dial can end well before the periodic cadence fires.
    fn drop(&mut self) {
        self.publish();
        if self.is_uplink_blackhole() {
            tracing::warn!(
                spoofed_drops = self.spoof.total(),
                spoofed_v4_mismatch = self.spoof.v4_mismatch,
                spoofed_v6_link_local = self.spoof.v6_link_local,
                spoofed_v6_unallocated = self.spoof.v6_unallocated,
                spoofed_v6_mismatch = self.spoof.v6_mismatch,
                spoofed_malformed = self.spoof.malformed,
                decode_errs = self.decode_errs,
                exit_id_mismatches = self.exit_id_mismatches,
                session_errs = self.session_errs,
                session_evicted = self.session_evicted,
                open_errs = self.open_errs,
                replays = self.replays,
                pool_drops = self.pool_drops,
                rate_drops = self.rate_drops,
                tun_write_errs = self.tun_write_errs,
                dummies = self.dummies,
                control_frames = self.control_frames,
                pump = self.label,
                "rx_task ended having delivered NO uplink to the TUN: this session black-holed"
            );
        } else {
            tracing::debug!(
                datagrams = self.datagrams,
                opened = self.opened,
                to_tun = self.to_tun,
                spoofed_drops = self.spoof.total(),
                pump = self.label,
                "rx_task ended"
            );
        }
    }
}

/// Per-connection tx counters, same rationale as [`RxReport`].
pub(crate) struct TxReport {
    pub(crate) from_tun: u64,
    pub(crate) seal_errs: u64,
    pub(crate) encode_errs: u64,
    pub(crate) sent: u64,
    pub(crate) rate_drops: u64,
    pub(crate) last_report: Instant,
    pub(crate) label: &'static str,
}

impl TxReport {
    pub(crate) fn new(label: &'static str) -> Self {
        Self {
            from_tun: 0,
            seal_errs: 0,
            encode_errs: 0,
            sent: 0,
            rate_drops: 0,
            last_report: Instant::now(),
            label,
        }
    }

    pub(crate) fn maybe_emit(&mut self, too_large: u64, mtu_reflected: u64) {
        if !self.from_tun.is_multiple_of(RX_REPORT_CHECK_EVERY)
            || self.last_report.elapsed() < RX_REPORT_INTERVAL
        {
            return;
        }
        tracing::debug!(
            from_tun = self.from_tun,
            seal_errs = self.seal_errs,
            encode_errs = self.encode_errs,
            sent = self.sent,
            rate_drops = self.rate_drops,
            too_large,
            mtu_reflected,
            pump = self.label,
            "tx_task report"
        );
        self.last_report = Instant::now();
    }
}

/// The downlink steps every tx pump runs before the seal, which is the only
/// part that differs between `/v1` and `/v2`: read the routed packet, apply
/// over-read backpressure, and adapt it to the live inner budget.
///
/// `Break` ends the tx task (the downlink source is exhausted).
/// `Continue(None)` means the packet was consumed without producing anything
/// to seal (tail-dropped, or reflected as frag-needed).
///
/// A TCP segment cut to the budget yields its first piece and leaves the
/// others in `pending`, which the next calls serve before reading the
/// channel again, so the pieces leave in order.
#[allow(clippy::too_many_arguments)] // one call per pump; a struct would only rename the list
pub(crate) async fn next_sealable<T: PacketDevice>(
    down_rx: &mut tokio::sync::mpsc::Receiver<Vec<u8>>,
    pending: &mut VecDeque<Vec<u8>>,
    conn: &Connection,
    tun: &T,
    frame_overhead: usize,
    over_budget: &mut OverBudget,
    reflections: &mut ReflectionGate,
    label: &'static str,
) -> ControlFlow<(), Option<Vec<u8>>> {
    let next = match pending.pop_front() {
        Some(piece) => Some(piece),
        None => down_rx.recv().await,
    };
    let Some(mut packet) = next else {
        return ControlFlow::Break(());
    };
    // Over-read backpressure: drop the newest packet BEFORE sealing (and
    // before any DAITA uplink-sent event, which must only fire for a packet
    // that actually egresses) when the client's connection buffer is near
    // full. See the gate helper.
    if overread_gate_should_drop(conn, warrenguard_config::knobs::exit_overread_gate_mtus()) {
        return ControlFlow::Continue(None);
    }
    let budget = inner_budget(conn.max_datagram_size(), frame_overhead);
    let verdict = judge_against_budget(&mut packet, budget, reflections, Instant::now());
    let (reflection, first) = match verdict {
        BudgetVerdict::Seal => return ControlFlow::Continue(Some(packet)),
        BudgetVerdict::Split { pieces, reflection } => {
            if over_budget.cut.hit() {
                tracing::warn!(
                    over_budget = over_budget.cut.count(),
                    mtu_reflected = reflections.sent(),
                    budget,
                    pieces = pieces.len(),
                    pump = label,
                    "tx_task: TCP segment exceeds downlink budget, cut to fit"
                );
            }
            let mut pieces = pieces.into_iter();
            let first = pieces.next();
            pending.extend(pieces);
            (reflection, first)
        }
        BudgetVerdict::Drop { reflection } => {
            if over_budget.dropped.hit() {
                tracing::warn!(
                    over_budget = over_budget.dropped.count(),
                    mtu_reflected = reflections.sent(),
                    budget,
                    pump = label,
                    "tx_task: packet exceeds downlink budget, reflecting frag-needed instead of sealing"
                );
            }
            (reflection, None)
        }
    };
    if let Some(ptb) = reflection
        && let Err(e) = tun.send(&ptb).await
    {
        tracing::trace!(error = %e, pump = label, "tx_task: frag-needed reflection tun write failed");
    }
    ControlFlow::Continue(first)
}

/// What the downlink does with one inner packet, held against the budget.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BudgetVerdict {
    /// It fits (a SYN may have been clamped to): seal it.
    Seal,
    /// It is a TCP segment over the budget: seal `pieces` instead, in order
    /// ([`split_tcp_segment`]), and write `reflection` into the TUN when
    /// there is one, so a sender that honours it stops needing the cut.
    Split {
        pieces: Vec<Vec<u8>>,
        reflection: Option<Vec<u8>>,
    },
    /// It is over the budget: drop it, and write `reflection` into the TUN
    /// when there is one.
    Drop { reflection: Option<Vec<u8>> },
}

/// Holds `packet` against `budget` (see [`adapt_inner_for_budget`]), and lets
/// an error about it out only when `reflections` admits one at `now`.
pub(crate) fn judge_against_budget(
    packet: &mut [u8],
    budget: u16,
    reflections: &mut ReflectionGate,
    now: Instant,
) -> BudgetVerdict {
    let Some(ptb) = adapt_inner_for_budget(packet, budget) else {
        return BudgetVerdict::Seal;
    };
    let reflection = reflections.admits(packet, now).then_some(ptb);
    match split_tcp_segment(packet, budget) {
        Some(pieces) => BudgetVerdict::Split { pieces, reflection },
        None => BudgetVerdict::Drop { reflection },
    }
}

/// Put one already-sealed downlink frame on the wire. `Break` means the
/// connection can never carry another datagram, so the tx task must end.
pub(crate) fn send_sealed(
    conn: &Connection,
    bytes: Vec<u8>,
    class: DatagramClass,
    too_large: &mut RateLimited,
    label: &'static str,
) -> ControlFlow<()> {
    match conn.send_datagram_classified(bytes.into(), class) {
        Ok(()) => ControlFlow::Continue(()),
        // Transient: Quinn's black-hole detector can lower the path-MTU
        // estimate under a loss burst, making an already-sealed frame "too
        // large" for a moment. Drop the packet (TCP retransmits); returning
        // here used to permanently mute this connection's downlink while QUIC
        // stayed alive, collapsing every bonded flow onto the last surviving
        // sender (2026-06-11 incident).
        Err(SendDatagramError::TooLarge) => {
            if too_large.hit() {
                tracing::warn!(
                    too_large = too_large.count(),
                    pump = label,
                    "tx_task: datagram too large for current path MTU, dropped"
                );
            }
            ControlFlow::Continue(())
        }
        // Connection gone (or datagrams disabled by the peer): nothing further
        // can ever be sent on this conn.
        Err(_) => ControlFlow::Break(()),
    }
}

/// DAITA state shared by a connection's rx, tx and timer tasks.
pub(crate) struct DaitaShared {
    pub(crate) state: Mutex<DaitaState>,
    /// Woken whenever rx or tx fires events that may have scheduled a closer
    /// action timer. Without it the timer parks on the placeholder deadline it
    /// read before any event fired and the machine never produces a dummy.
    /// `Notify` consolidates wake-ups: a burst of events wakes the timer once,
    /// which then re-reads an already up-to-date state.
    pub(crate) changed: tokio::sync::Notify,
}

/// A connection's DAITA cover driver, or nothing when this connection runs no
/// machine. Keeping the un-armed case an empty `Option` means the pump has one
/// shape while a connection without cover pays neither the shared lock nor the
/// clock read the maybenot choreography needs, and spawns no timer task.
#[derive(Clone)]
pub struct DaitaSink(Option<Arc<DaitaShared>>);

impl DaitaSink {
    /// A connection running no cover machine: every hook is a null check.
    #[must_use]
    pub const fn off() -> Self {
        Self(None)
    }

    /// A connection driving `state`, with the timer wake-up channel its
    /// three tasks share.
    #[must_use]
    pub fn armed(state: DaitaState) -> Self {
        Self(Some(Arc::new(DaitaShared {
            state: Mutex::new(state),
            changed: tokio::sync::Notify::new(),
        })))
    }

    /// The shared state a connection's timer task drives, or `None` when
    /// this connection runs no cover machine and needs no timer at all.
    pub(crate) fn shared(&self) -> Option<&Arc<DaitaShared>> {
        self.0.as_ref()
    }

    /// Push `events` into the machine and wake the timer, if this connection
    /// has one.
    pub fn fire(&self, events: &[DaitaEvent]) {
        if let Some(shared) = &self.0 {
            shared.state.lock().fire_events(events, Instant::now());
            shared.changed.notify_one();
        }
    }

    /// The event sequence for one real (non-dummy) packet sent downlink,
    /// fired BEFORE the seal so the framework observes the egress timing
    /// independently of any QUIC backpressure in `send_datagram`.
    pub(crate) fn on_real_uplink_sent(&self) {
        if let Some(shared) = &self.0 {
            shared.state.lock().on_real_uplink_sent(Instant::now());
            shared.changed.notify_one();
        }
    }

    /// Live emission profile for the close log: zeroes when this connection
    /// ran no machine.
    pub(crate) fn snapshot(&self) -> (DaitaMetrics, usize) {
        match &self.0 {
            Some(shared) => {
                let st = shared.state.lock();
                (st.metrics(), st.machines_count())
            }
            None => (DaitaMetrics::default(), 0),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A peer on the public internet: the far end of every synthetic packet
    /// these tests push through the gates.
    const PEER: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);

    /// Packet device whose writes always fail, so the rx pump's fatal
    /// consecutive-error cap is reachable without a real TUN.
    #[derive(Clone)]
    struct FailingTun;

    impl PacketDevice for FailingTun {
        async fn recv(&self) -> std::io::Result<Vec<u8>> {
            std::future::pending().await
        }

        async fn send(&self, _packet: &[u8]) -> std::io::Result<()> {
            Err(std::io::Error::other("tun down"))
        }

        fn try_recv(&self) -> std::io::Result<Option<Vec<u8>>> {
            Ok(None)
        }
    }

    /// Builds a minimal IPv4 packet (20-byte header) with the given src.
    fn ipv4_packet_from(src: Ipv4Addr) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[12..16].copy_from_slice(&src.octets());
        p
    }

    /// The gate is a kill-switchable safety, not a hard-coded behaviour: with
    /// `gate_mtus == 0` it must NEVER drop, even when the send buffer is empty.
    #[test]
    fn overread_gate_disabled_never_drops() {
        assert!(
            !overread_should_drop(0, 1280, 0),
            "disabled gate must pass a full buffer"
        );
        assert!(!overread_should_drop(1_000_000, 1280, 0));
    }

    /// The gate's whole purpose: when the connection's datagram send buffer has
    /// less than `gate_mtus` MTUs of room, the NEW packet is tail-dropped before
    /// it can deepen the standing queue into the CoDel oldest-first head-drop.
    #[test]
    fn overread_gate_drops_when_buffer_near_full() {
        // 1 KiB of room left, 4-MTU (5120 B) low-water at a 1280 B MTU: drop.
        assert!(overread_should_drop(1024, 1280, 4));
        // No room at all: drop.
        assert!(overread_should_drop(0, 1280, 4));
    }

    /// Symmetric to the drop case: with plenty of room the gate is a no-op, so
    /// the datapath is unchanged whenever the connection is draining normally.
    #[test]
    fn overread_gate_passes_when_space_available() {
        assert!(!overread_should_drop(100_000, 1280, 4));
        // Exactly at the low-water is enough room (strict `<`): the boundary
        // packet passes, so the gate never fires one MTU too early.
        assert!(
            !overread_should_drop(4 * 1280, 1280, 4),
            "at the low-water, pass"
        );
        // One byte under the low-water fires.
        assert!(
            overread_should_drop(4 * 1280 - 1, 1280, 4),
            "just under the low-water, drop"
        );
    }

    /// Relative keying (the property that lets the gate survive fork.11's
    /// BDP-adaptive buffer without a fixed 16-MiB constant): the SAME `gate_mtus`
    /// yields a threshold that scales with the connection's live MTU. With the
    /// same 5000 B of room, a 1000 B MTU (threshold 4000) passes but a 2000 B
    /// MTU (threshold 8000) drops.
    #[test]
    fn overread_gate_threshold_is_relative_to_mtu() {
        assert!(!overread_should_drop(5000, 1000, 4), "5000 >= 4*1000, pass");
        assert!(overread_should_drop(5000, 2000, 4), "5000 < 4*2000, drop");
    }

    #[test]
    fn rate_limited_logs_the_first_hit_then_every_nth() {
        let mut r = RateLimited::new(4);
        let logged: Vec<bool> = (0..9).map(|_| r.hit()).collect();
        assert_eq!(
            logged,
            vec![true, false, false, true, false, false, false, true, false],
            "a rate-limited counter must surface the first occurrence immediately \
             and then only every nth"
        );
        assert_eq!(r.count(), 9, "every hit is counted, logged or not");
    }

    #[test]
    fn a_cut_segment_is_logged_far_less_often_than_a_dropped_packet() {
        // On a real exit, one nested download from a sender that ignores the
        // frag-needed had 22848 segments cut in 33 s: 358 lines at one per 64.
        let mut logs = OverBudget::new();
        let cut_lines = (0..22_848).filter(|_| logs.cut.hit()).count();
        let drop_lines = (0..128).filter(|_| logs.dropped.hit()).count();
        assert_eq!(
            cut_lines, 3,
            "a cut delivers the data and is routine under a deaf sender: \
             a handful of lines, never hundreds"
        );
        assert_eq!(
            drop_lines, 3,
            "a drop loses data and stays visible every 64"
        );
        assert_eq!(
            logs.dropped.count(),
            128,
            "cuts and drops are counted apart"
        );
    }

    #[tokio::test]
    async fn tun_writer_drops_transient_errors_then_declares_the_device_fatal() {
        // A wedged TUN must end the rx pump so the connection is torn down and
        // the client redials, instead of silently black-holing every packet
        // for the rest of the session.
        let mut w = TunWriter::new(FailingTun, "test");
        for i in 1..MAX_CONSECUTIVE_TUN_WRITE_ERRORS {
            assert!(
                w.write(b"x").await == TunWrite::Dropped,
                "error {i} is below the cap and must only drop the packet"
            );
        }
        assert!(
            w.write(b"x").await == TunWrite::Fatal,
            "the cap must end the pump"
        );
    }

    #[tokio::test]
    async fn tun_writer_success_resets_the_error_run() {
        // A device that fails intermittently must never accumulate toward the
        // fatal cap: only an UNBROKEN run means the device is gone.
        let mut w = TunWriter::new(FailingTun, "test");
        for _ in 0..MAX_CONSECUTIVE_TUN_WRITE_ERRORS - 1 {
            let _ = w.write(b"x").await;
        }
        w.consecutive_errors = 0; // what one successful write does
        assert!(
            w.write(b"x").await == TunWrite::Dropped,
            "after a success the run restarts from zero"
        );
    }

    #[test]
    fn spoof_gate_admits_only_the_assigned_source_address() {
        let assigned = Ipv4Addr::new(10, 66, 0, 7);
        let mut gate = SpoofGate::new(assigned, None, "test");
        assert!(
            gate.admits(&ipv4_packet_from(assigned)),
            "the client's own assigned address must pass"
        );
        assert!(
            !gate.admits(&ipv4_packet_from(Ipv4Addr::new(10, 66, 0, 8))),
            "a neighbour's tunnel address must be dropped"
        );
        assert!(
            !gate.admits(&ipv4_packet_from(Ipv4Addr::new(93, 184, 216, 34))),
            "an arbitrary forged public source must be dropped"
        );
        assert_eq!(
            gate.tally().total(),
            2,
            "every rejection is counted for the report"
        );
    }

    #[test]
    fn spoof_gate_drops_v6_when_the_connection_is_v4_only() {
        // A v4-only session has no expected v6 source, so a v6 packet has
        // nothing to be gated against and must not reach the TUN.
        let mut gate = SpoofGate::new(Ipv4Addr::new(10, 66, 0, 7), None, "test");
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        assert!(!gate.admits(&v6));
    }

    #[test]
    fn spoof_gate_tallies_each_refusal_under_its_own_class() {
        // `spoofed_source` alone cannot separate the attack the gate exists
        // for from a client's own link-local chatter, and the two want
        // opposite responses. The classes are what a scrape reads.
        let mut gate = SpoofGate::new(Ipv4Addr::new(10, 66, 0, 7), None, "test");
        gate.admits(&ipv4_packet_from(Ipv4Addr::new(10, 66, 0, 8)));

        let mut link_local = vec![0u8; 60];
        link_local[0] = 0x60;
        link_local[8] = 0xfe;
        link_local[9] = 0x80;
        gate.admits(&link_local);
        gate.admits(&link_local);

        let mut routable = vec![0u8; 60];
        routable[0] = 0x60;
        routable[8] = 0x20;
        routable[9] = 0x01;
        gate.admits(&routable);

        gate.admits(&[0x45; 10]);

        let tally = gate.tally();
        assert_eq!(tally.v4_mismatch, 1);
        assert_eq!(tally.v6_link_local, 2);
        assert_eq!(tally.v6_unallocated, 1);
        assert_eq!(tally.v6_mismatch, 0);
        assert_eq!(tally.malformed, 1);
        assert_eq!(
            tally.total(),
            5,
            "the classes must account for every refusal, or the breakdown \
             would not sum to the spoofed_source series it refines"
        );
    }

    /// The pool every synthetic client in these tests is allocated from,
    /// matching the fleet's `10.66.0.0/16` with its gateway at `.1`.
    fn test_pool() -> TunnelPool {
        TunnelPool::new(Ipv4Addr::new(10, 66, 0, 0), 16, Ipv4Addr::new(10, 66, 0, 1))
    }

    #[test]
    fn the_pool_gate_refuses_a_packet_aimed_at_a_neighbour_and_counts_it() {
        // The defect of 2026-08-16: one session addressing another
        // session's assigned tunnel address on the same exit. The kernel
        // rule drops it now; this gate is the same policy above the
        // firewall, so an exit whose ruleset is wrong still holds.
        let mut gate = PoolGate::new(test_pool(), "test");
        let pkt = ipv4_tcp_full(
            Ipv4Addr::new(10, 66, 3, 7),
            Ipv4Addr::new(10, 66, 9, 12),
            51_000,
            22,
        );
        assert!(!gate.admits(&pkt));
        assert_eq!(gate.drops(), 1, "a refusal must be counted");
    }

    #[test]
    fn the_pool_gate_lets_the_gateway_through_at_every_port() {
        // The resolver answers on :53 there and the NAT-PMP server on
        // :5351, so an exception scoped to one port black-holes every port
        // mapping a client asks for.
        let mut gate = PoolGate::new(test_pool(), "test");
        let client = Ipv4Addr::new(10, 66, 3, 7);
        let gw = Ipv4Addr::new(10, 66, 0, 1);
        assert!(gate.admits(&ipv4_tcp_full(client, gw, 51_000, 53)));
        assert!(gate.admits(&ipv4_tcp_full(client, gw, 51_001, 5351)));
        assert_eq!(gate.drops(), 0);
    }

    #[test]
    fn the_pool_gate_leaves_internet_bound_traffic_alone() {
        let mut gate = PoolGate::new(test_pool(), "test");
        let pkt = ipv4_tcp_full(Ipv4Addr::new(10, 66, 3, 7), PEER, 51_000, 443);
        assert!(gate.admits(&pkt));
        assert_eq!(
            gate.drops(),
            0,
            "the gate must cost the ordinary datapath nothing"
        );
    }

    #[test]
    fn the_pool_gate_admits_cover_traffic_which_carries_no_destination() {
        let mut gate = PoolGate::new(test_pool(), "test");
        let dummy = vec![warrenguard_pump::DAITA_DUMMY_FIRST_BYTE; 1280];
        assert!(gate.admits(&dummy));
    }

    #[test]
    fn spoof_gate_admits_without_tallying_anything() {
        let assigned = Ipv4Addr::new(10, 66, 0, 7);
        let mut gate = SpoofGate::new(assigned, None, "test");
        assert!(gate.admits(&ipv4_packet_from(assigned)));
        assert_eq!(
            gate.tally(),
            SpoofTally::default(),
            "an admitted packet must leave every class at zero"
        );
    }

    #[test]
    fn cover_traffic_is_classified_as_cover_and_never_as_a_spoofed_source() {
        // The `/v2` pump had no dummy branch, so every DAITA dummy a client
        // sent fell through to the anti-spoof gate and was counted as a
        // spoofed source: our own defense, reported as an attack signal, on
        // the datapath the whole fleet serves. Live on 2026-08-02:
        // `spoofed_source=28` against 105 forwarded, every WARN `pump="v2"`.
        let dummy = vec![warrenguard_pump::DAITA_DUMMY_FIRST_BYTE; 1280];
        assert!(
            matches!(classify_uplink(&dummy), UplinkKind::DaitaDummy),
            "a dummy is cover traffic, whichever pump reads it"
        );
    }

    #[test]
    fn a_real_inner_packet_is_classified_as_a_packet_to_forward() {
        let pkt = ipv4_tcp_full(
            Ipv4Addr::new(10, 66, 0, 7),
            Ipv4Addr::new(93, 184, 216, 34),
            51_000,
            443,
        );
        assert!(matches!(classify_uplink(&pkt), UplinkKind::Packet));
    }

    #[test]
    fn a_control_message_on_the_data_path_is_classified_as_control() {
        // 0xC0 is the control marker and is not a valid IP version nibble,
        // so it must never be mistaken for cover traffic nor forwarded.
        let control = warrenguard_multihop::encode_control(
            &warrenguard_multihop::WarrenControlMessage::Rejected,
        )
        .expect("encode a control message");
        assert!(matches!(
            classify_uplink(&control),
            UplinkKind::ControlFrame
        ));
    }

    #[test]
    fn an_anchor_request_is_handed_over_and_every_other_control_frame_dropped() {
        // The one uplink control datagram the exit acts on: the anchor
        // registration of a main session. Every other one stays dropped.
        let sealed = warrenguard_multihop::SealedToApi::from_bytes(&[0x5A; 81]);
        let request = warrenguard_multihop::encode_control(
            &warrenguard_multihop::WarrenControlMessage::RouteAnchorRequest {
                sealed_anchor: sealed,
                session_token: None,
            },
        )
        .expect("encode");
        match classify_uplink(&request) {
            UplinkKind::AnchorRequest(frame) => {
                assert_eq!(
                    frame.sealed_anchor,
                    warrenguard_multihop::RouteBlob::V1(sealed)
                );
                assert!(frame.session_token.is_none());
            }
            other => panic!("an anchor request must reach its handler, got {other:?}"),
        }
        let part = warrenguard_multihop::encode_control(
            &warrenguard_multihop::WarrenControlMessage::RouteAnchorRequestPart {
                request_id: 9,
                index: 1,
                count: 2,
                bytes: vec![0x77; 3],
            },
        )
        .expect("encode");
        assert_eq!(
            classify_uplink(&part),
            UplinkKind::AnchorRequestPart {
                request_id: 9,
                index: 1,
                count: 2,
                bytes: vec![0x77; 3],
            },
            "a part of a v2 registration reaches the handler that reassembles it"
        );
        let ack = warrenguard_multihop::encode_control(
            &warrenguard_multihop::WarrenControlMessage::RouteAnchorAck {
                status: 0,
                max_routes: 32,
            },
        )
        .expect("encode");
        assert_eq!(classify_uplink(&ack), UplinkKind::ControlFrame);
    }

    #[test]
    fn a_lease_refresh_is_handed_over_with_its_token_and_its_ack_dropped() {
        let token = warrenguard_wire::SessionToken([0x3C; warrenguard_wire::SESSION_TOKEN_LEN]);
        let refresh = warrenguard_multihop::encode_control(
            &warrenguard_multihop::WarrenControlMessage::LeaseRefresh {
                session_token: Some(Box::new(token)),
            },
        )
        .expect("encode");
        assert_eq!(
            classify_uplink(&refresh),
            UplinkKind::LeaseRefresh(Some(Box::new(token)))
        );
        let announce = warrenguard_multihop::encode_control(
            &warrenguard_multihop::WarrenControlMessage::LeaseRefresh {
                session_token: None,
            },
        )
        .expect("encode");
        assert_eq!(classify_uplink(&announce), UplinkKind::LeaseRefresh(None));
        let ack = warrenguard_multihop::encode_control(
            &warrenguard_multihop::WarrenControlMessage::LeaseRefreshAck { status: 5 },
        )
        .expect("encode");
        assert_eq!(
            classify_uplink(&ack),
            UplinkKind::ControlFrame,
            "an exit-to-client message arriving uplink is dropped"
        );
    }

    #[test]
    fn an_empty_datagram_is_cover_and_not_a_packet() {
        assert!(matches!(classify_uplink(&[]), UplinkKind::DaitaDummy));
    }

    #[test]
    fn a_pump_that_delivered_no_real_uplink_to_the_tun_is_a_blackhole() {
        // The shape that cost 2026-08-02 its afternoon: the session is up,
        // the client's uplink arrives, and not one packet reaches the exit's
        // TUN. Nothing in the log said so, because every drop class is
        // rate-limited to its first occurrence.
        let mut report = RxReport::new("test");
        report.datagrams = 6;
        report.opened = 6;
        assert!(
            report.is_uplink_blackhole(),
            "6 authenticated datagrams in and 0 to the TUN is a black-hole"
        );
    }

    #[test]
    fn a_pump_that_delivered_anything_is_not_a_blackhole() {
        let mut report = RxReport::new("test");
        report.datagrams = 6;
        report.opened = 6;
        report.to_tun = 1;
        assert!(
            !report.is_uplink_blackhole(),
            "one delivered packet proves the path works"
        );
    }

    #[test]
    fn a_pump_that_only_saw_cover_and_control_traffic_is_not_a_blackhole() {
        // DAITA dummies and control frames are dropped by design and never
        // reach a TUN, so a connection carrying only those has black-holed
        // nothing and must not raise the alarm.
        let mut report = RxReport::new("test");
        report.datagrams = 9;
        report.opened = 9;
        report.dummies = 7;
        report.control_frames = 2;
        assert!(
            !report.is_uplink_blackhole(),
            "cover and control traffic never reaches the TUN by design"
        );
    }

    #[test]
    fn a_pump_that_never_authenticated_a_datagram_is_not_a_blackhole() {
        // Traffic rejected BEFORE it was ever opened was never this client's
        // uplink: an internet scanner's garbage, a stale key after an epoch
        // rotation, a reconnect burst hitting the session-creation rate limit.
        // Counting it would flood the alarm exactly when the exit is busiest,
        // which is when the alarm has to be readable.
        let mut report = RxReport::new("test");
        report.datagrams = 40;
        report.decode_errs = 10;
        report.exit_id_mismatches = 10;
        report.session_errs = 10;
        report.open_errs = 5;
        report.replays = 5;
        assert!(
            !report.is_uplink_blackhole(),
            "a connection that never authenticated a datagram black-holed nothing"
        );
    }

    #[test]
    fn a_pump_whose_own_session_was_evicted_under_it_is_a_blackhole() {
        // No frame authenticates once the session is gone, so `opened` stays
        // at zero, yet every one of them was this client's real uplink: the
        // frames named the session the connection itself was set up with.
        let mut report = RxReport::new("test");
        report.datagrams = 12;
        report.session_errs = 12;
        report.session_evicted = 12;
        assert!(
            report.is_uplink_blackhole(),
            "a connection whose every frame missed its own evicted session black-holed its uplink"
        );
    }

    #[test]
    fn an_idle_pump_that_saw_nothing_at_all_is_not_a_blackhole() {
        let report = RxReport::new("test");
        assert!(
            !report.is_uplink_blackhole(),
            "a connection with no uplink at all has dropped nothing"
        );
    }

    #[test]
    fn flow_noter_announces_a_flow_once_however_many_packets_it_carries() {
        // The router lock is only taken on a `true`, so a bulk transfer must
        // answer from the memo after its first packet.
        let ip = Ipv4Addr::new(10, 66, 0, 7);
        let pkt = ipv4_tcp_full(ip, PEER, 4242, 443);
        let mut noter = FlowNoter::default();
        assert!(noter.is_first_of_flow(&pkt), "the first packet announces");
        for _ in 0..5 {
            assert!(
                !noter.is_first_of_flow(&pkt),
                "every later packet of the same flow must answer from the memo"
            );
        }
    }

    #[test]
    fn a_relearn_signal_makes_the_next_packet_of_a_known_flow_announce_again() {
        // The memo answers every later packet of a flow, so a connection that
        // reuses a flow a replaced predecessor had taught the router (a
        // restarted client on its old forwarded port, the NAT-PMP exchange
        // with the gateway) never announced it again: its replies stayed on
        // the dead connection until that one was evicted (bench, 2026-12-05).
        let ip = Ipv4Addr::new(10, 66, 0, 7);
        let pkt = ipv4_tcp_full(ip, PEER, 41641, 5351);
        let relearn = Arc::new(AtomicU64::new(0));
        let mut noter = FlowNoter::with_relearn(Arc::clone(&relearn));
        assert!(noter.is_first_of_flow(&pkt));
        assert!(!noter.is_first_of_flow(&pkt));

        relearn.fetch_add(1, Ordering::Relaxed);

        assert!(
            noter.is_first_of_flow(&pkt),
            "after the signal the flow is announced again"
        );
        assert!(
            !noter.is_first_of_flow(&pkt),
            "once: the signal is consumed by the announce"
        );
    }

    #[test]
    fn flow_noter_clears_at_the_cap_so_the_memo_stays_bounded() {
        // The memo is per-connection and must not grow with a scanner opening
        // unbounded flows.
        let ip = Ipv4Addr::new(10, 66, 0, 7);
        let mut noter = FlowNoter::default();
        for port in 0..=u16::try_from(FLOW_TABLE_CAP_PER_IP).expect("cap fits a port") {
            noter.is_first_of_flow(&ipv4_tcp_full(ip, PEER, port, 443));
        }
        assert!(
            noter.0.len() <= FLOW_TABLE_CAP_PER_IP,
            "the flow memo must stay bounded, got {}",
            noter.0.len()
        );
    }

    #[test]
    fn a_connection_without_cover_allocates_no_daita_state() {
        // The un-armed case is the common one (a client that did not negotiate
        // DAITA, or a DAITA-off exit); it must cost nothing per packet and
        // report an honest empty profile at close.
        let off = DaitaSink::off();
        off.fire(&[DaitaEvent::TunnelRecv]);
        off.on_real_uplink_sent();
        let (metrics, machines) = off.snapshot();
        assert_eq!(machines, 0);
        assert_eq!(metrics.padding_fired, 0);
    }

    #[test]
    fn an_armed_sink_reports_the_machines_it_actually_drives() {
        // The per-conn close log reads this snapshot, so ops can tell a
        // connection that really ran cover from one that only sat on a
        // DAITA-armed exit. A wrong count here would claim protection that
        // was never applied.
        let cfg = warrenguard_daita::DaitaPool::default_pool()
            .pick_named_os("tamaraw")
            .expect("curated pool carries tamaraw");
        let armed =
            DaitaSink::armed(DaitaState::from_config(&cfg, Instant::now()).expect("state builds"));
        let (_, machines) = armed.snapshot();
        assert!(
            machines > 0,
            "an armed sink must report the machines it drives"
        );
        armed.fire(&[DaitaEvent::TunnelRecv]);
        armed.on_real_uplink_sent();
        assert!(
            armed.snapshot().1 > 0,
            "firing events must not disarm the connection's machines"
        );
    }

    /// Builds a minimal IPv4 TCP packet with explicit src/dst IP and ports,
    /// so uplink and its downlink reply can be constructed as mirror images.
    pub(crate) fn ipv4_tcp_full(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut p = vec![0u8; 24];
        p[0] = 0x45;
        p[6] = 0x40; // DF, as Linux TCP sets it
        p[9] = 6; // TCP
        p[12..16].copy_from_slice(&src_ip.octets());
        p[16..20].copy_from_slice(&dst_ip.octets());
        p[20..22].copy_from_slice(&src_port.to_be_bytes());
        p[22..24].copy_from_slice(&dst_port.to_be_bytes());
        p
    }

    #[test]
    fn canonical_flow_key_is_direction_agnostic() {
        let client = Ipv4Addr::new(10, 66, 0, 7);
        let peer = Ipv4Addr::new(93, 184, 216, 34);
        // Uplink (client -> peer) and its downlink reply (peer -> client)
        // are mirror images; they MUST hash to the same flow key.
        let up = ipv4_tcp_full(client, peer, 51000, 443);
        let down = ipv4_tcp_full(peer, client, 443, 51000);
        assert_eq!(
            canonical_flow_key(&up),
            canonical_flow_key(&down),
            "reverse directions of one flow must share a key"
        );
        // A different flow (other client port) must differ.
        let other = ipv4_tcp_full(client, peer, 51001, 443);
        assert_ne!(canonical_flow_key(&up), canonical_flow_key(&other));
        // Non-TCP/UDP yields None (caller falls back to the plain hash).
        let mut icmp = up.clone();
        icmp[9] = 1;
        assert_eq!(canonical_flow_key(&icmp), None);
    }

    /// Minimal IPv4 TCP SYN carrying one MSS option, enough for
    /// `clamp_syn_mss` to locate and rewrite it. Checksums are irrelevant
    /// here: `adapt_inner_for_budget` never reads them, and the incremental
    /// checksum maintenance itself is already vector-tested in
    /// `warrenguard_transport_core`.
    fn syn_packet(mss: u16) -> Vec<u8> {
        let mut p = vec![0u8; 44];
        p[0] = 0x45; // version 4, IHL 20
        p[9] = 6; // proto TCP
        let t = 20;
        p[t + 12] = 6 << 4; // data offset: 24 bytes (20 base + 4-byte MSS option)
        p[t + 13] = 0x02; // SYN
        p[t + 20] = 2; // MSS option kind
        p[t + 21] = 4; // MSS option length
        p[t + 22..t + 24].copy_from_slice(&mss.to_be_bytes());
        p
    }

    #[test]
    fn adapt_inner_for_budget_clamps_a_syn_and_sends_it() {
        let mut pkt = syn_packet(1460);
        assert_eq!(
            adapt_inner_for_budget(&mut pkt, 200),
            None,
            "a clamped SYN is sent, never reflected"
        );
        let mss = u16::from_be_bytes([pkt[20 + 22], pkt[20 + 23]]);
        assert!(
            mss < 1460,
            "MSS option must have been lowered to fit the budget"
        );
    }

    #[test]
    fn adapt_inner_for_budget_leaves_a_fitting_non_syn_packet_untouched() {
        let mut pkt = ipv4_tcp_full(
            Ipv4Addr::new(93, 184, 216, 34),
            Ipv4Addr::new(10, 66, 0, 7),
            443,
            51000,
        );
        let original = pkt.clone();
        assert_eq!(adapt_inner_for_budget(&mut pkt, u16::MAX), None);
        assert_eq!(
            pkt, original,
            "a fitting non-SYN packet must stay untouched"
        );
    }

    #[test]
    fn adapt_inner_for_budget_reflects_frag_needed_for_an_oversized_non_syn_packet() {
        let mut pkt = vec![0u8; 1300];
        pkt[0] = 0x45;
        pkt[6] = 0x40; // DF: the sender does path MTU discovery
        pkt[9] = 17; // UDP: irrelevant to the too-large path
        pkt[12..16].copy_from_slice(&[93, 184, 216, 34]);
        pkt[16..20].copy_from_slice(&[10, 66, 12, 34]);
        let icmp =
            adapt_inner_for_budget(&mut pkt, 1200).expect("oversized packet must be reflected");
        assert_eq!(icmp[0] >> 4, 4);
        assert_eq!(icmp[9], 1, "ICMP");
        assert_eq!(icmp[20], 3, "destination unreachable");
        assert_eq!(icmp[21], 4, "fragmentation needed");
        assert_eq!(
            u16::from_be_bytes([icmp[26], icmp[27]]),
            1200,
            "next-hop MTU echoes the live budget"
        );
    }

    #[test]
    fn adapt_inner_for_budget_reflects_from_the_address_the_packet_was_going_to() {
        // The exit writes the reflection into its TUN for the kernel to
        // forward, and the tunnel gateway is the exit's own address on that
        // device: a packet arriving there from it is a martian the kernel
        // drops. The client's tunnel address is a peer on the device.
        let mut pkt = vec![0u8; 1300];
        pkt[0] = 0x45;
        pkt[6] = 0x40; // DF: the sender does path MTU discovery
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[93, 184, 216, 34]);
        pkt[16..20].copy_from_slice(&[10, 66, 12, 34]);
        let icmp =
            adapt_inner_for_budget(&mut pkt, 1200).expect("oversized packet must be reflected");
        assert_eq!(
            &icmp[12..16],
            &[10, 66, 12, 34],
            "sourced from the dropped packet's destination"
        );
        assert_eq!(
            &icmp[16..20],
            &[93, 184, 216, 34],
            "sent to the dropped packet's source"
        );
        assert_eq!(
            warrenguard_transport_core::internet_checksum(0, &icmp[..20]),
            0,
            "IP checksum valid"
        );
    }

    #[test]
    fn adapt_inner_for_budget_reflects_packet_too_big_from_the_v6_address_the_packet_was_going_to()
    {
        let server = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x34);
        let client = std::net::Ipv6Addr::new(0xfdcc, 0xf, 1, 0, 0, 0, 0x12, 0x34);
        let mut pkt = vec![0u8; 1300];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&1260u16.to_be_bytes());
        pkt[6] = 17;
        pkt[8..24].copy_from_slice(&server.octets());
        pkt[24..40].copy_from_slice(&client.octets());
        let icmp =
            adapt_inner_for_budget(&mut pkt, 1200).expect("oversized packet must be reflected");
        assert_eq!(icmp[40], 2, "packet too big");
        assert_eq!(
            &icmp[8..24],
            &client.octets(),
            "sourced from the dropped packet's destination"
        );
        assert_eq!(
            &icmp[24..40],
            &server.octets(),
            "sent to the dropped packet's source"
        );
    }

    /// A downlink packet of one TCP flow from an origin server to a client.
    fn downlink_of_flow(client_port: u16) -> Vec<u8> {
        ipv4_tcp_full(
            Ipv4Addr::new(93, 184, 216, 34),
            Ipv4Addr::new(10, 66, 12, 34),
            443,
            client_port,
        )
    }

    /// A downlink packet without ports (protocol 50, ESP) from `server`.
    fn downlink_without_ports(server: Ipv4Addr) -> Vec<u8> {
        let mut p = ipv4_tcp_full(server, Ipv4Addr::new(10, 66, 12, 34), 0, 0);
        p[9] = 50;
        p
    }

    /// A TCP segment of one flow `payload` bytes long, from an origin server
    /// to a client: a valid header the cut can rewrite.
    fn tcp_segment_of_flow(client_port: u16, payload: usize) -> Vec<u8> {
        let mut p = downlink_of_flow(client_port);
        p.resize(40 + payload, 0);
        p[2..4].copy_from_slice(&((40 + payload) as u16).to_be_bytes());
        p[32] = 0x50; // a 20-byte TCP header
        p[33] = 0x18; // ACK + PSH
        p
    }

    /// A bulk TCP download over a budget that just dropped: every segment in
    /// flight is cut to fit and still sealed, and the server hears about it
    /// once.
    #[test]
    fn a_burst_of_tcp_segments_over_the_budget_is_cut_and_reflected_once() {
        let mut gate = ReflectionGate::new();
        let now = Instant::now();
        let verdicts: Vec<_> = (0..5)
            .map(|_| {
                judge_against_budget(&mut tcp_segment_of_flow(51_000, 1400), 1076, &mut gate, now)
            })
            .collect();
        for (i, verdict) in verdicts.iter().enumerate() {
            let BudgetVerdict::Split { pieces, reflection } = verdict else {
                panic!("segment {i} must be cut, got {verdict:?}");
            };
            assert_eq!(pieces.len(), 2, "segment {i}");
            assert!(pieces.iter().all(|p| p.len() <= 1076), "segment {i} fits");
            assert_eq!(reflection.is_some(), i == 0, "segment {i}: told once");
        }
    }

    /// A bulk download of another protocol over a budget that just dropped:
    /// every packet in flight is over it, and the server hears about it once.
    #[test]
    fn a_burst_over_the_budget_is_dropped_and_reflected_once() {
        let mut gate = ReflectionGate::new();
        let now = Instant::now();
        let over = |port| {
            let mut p = downlink_of_flow(port);
            p[9] = 17; // UDP: nothing to cut
            p.resize(1300, 0);
            p[2..4].copy_from_slice(&1300u16.to_be_bytes());
            p
        };
        let verdicts: Vec<_> = (0..5)
            .map(|_| judge_against_budget(&mut over(51_000), 1200, &mut gate, now))
            .collect();
        assert!(matches!(
            &verdicts[0],
            BudgetVerdict::Drop {
                reflection: Some(_)
            }
        ));
        assert!(
            verdicts[1..]
                .iter()
                .all(|v| *v == BudgetVerdict::Drop { reflection: None }),
            "the rest of the burst is dropped in silence"
        );
        assert_eq!(
            judge_against_budget(&mut downlink_of_flow(51_000), 1200, &mut gate, now),
            BudgetVerdict::Seal
        );
    }

    #[test]
    fn reflection_gate_answers_a_burst_on_one_flow_once() {
        // What a bulk download looks like when the budget drops under it:
        // every packet in flight is over it, within a few milliseconds.
        let mut gate = ReflectionGate::new();
        let start = Instant::now();
        let packet = downlink_of_flow(51_000);
        assert!(gate.admits(&packet, start), "the first packet is answered");
        for i in 1..640 {
            assert!(
                !gate.admits(&packet, start + Duration::from_micros(i * 30)),
                "packet {i} of the same flow must not be answered again"
            );
        }
        assert_eq!(gate.sent(), 1);
    }

    #[test]
    fn reflection_gate_answers_a_second_flow_of_the_connection_at_once() {
        let mut gate = ReflectionGate::new();
        let now = Instant::now();
        assert!(gate.admits(&downlink_of_flow(51_000), now));
        assert!(
            gate.admits(&downlink_of_flow(51_001), now),
            "another flow has not had its error yet"
        );
        assert_eq!(gate.sent(), 2);
    }

    #[test]
    fn reflection_gate_tells_port_less_flows_apart_by_their_addresses() {
        let mut gate = ReflectionGate::new();
        let now = Instant::now();
        let one = downlink_without_ports(Ipv4Addr::new(93, 184, 216, 34));
        let other = downlink_without_ports(Ipv4Addr::new(198, 51, 100, 7));
        assert!(gate.admits(&one, now));
        assert!(!gate.admits(&one, now), "the same exchange waits");
        assert!(gate.admits(&other, now), "another server is answered");
    }

    #[test]
    fn reflection_gate_tells_port_less_protocols_between_two_hosts_apart() {
        let mut gate = ReflectionGate::new();
        let now = Instant::now();
        let esp = downlink_without_ports(Ipv4Addr::new(93, 184, 216, 34));
        let mut gre = esp.clone();
        gre[9] = 47;
        assert!(gate.admits(&esp, now));
        assert!(gate.admits(&gre, now), "GRE does not wait on ESP");
    }

    #[test]
    fn reflection_gate_answers_a_flow_again_once_its_interval_has_passed() {
        // The sender's retransmission, should the first error have been lost.
        let mut gate = ReflectionGate::new();
        let start = Instant::now();
        let packet = downlink_of_flow(51_000);
        assert!(gate.admits(&packet, start));
        assert!(!gate.admits(
            &packet,
            start + REFLECTION_REPEAT - Duration::from_millis(1)
        ));
        assert!(gate.admits(&packet, start + REFLECTION_REPEAT));
    }

    #[test]
    fn reflection_gate_caps_a_connection_whatever_the_number_of_its_flows() {
        let mut gate = ReflectionGate::new();
        let start = Instant::now();
        let flows = u16::try_from(REFLECTIONS_PER_SECOND).expect("fits") + 40;
        let answered = (0..flows)
            .filter(|flow| gate.admits(&downlink_of_flow(40_000 + flow), start))
            .count();
        assert_eq!(answered, REFLECTIONS_PER_SECOND as usize);
        assert!(
            !gate.admits(
                &downlink_of_flow(39_999),
                start + Duration::from_millis(999)
            ),
            "the ceiling holds to the end of its second"
        );
        assert!(
            gate.admits(&downlink_of_flow(39_999), start + Duration::from_secs(1)),
            "the next second opens again"
        );
    }

    #[test]
    fn adapt_inner_for_budget_returns_none_when_the_packet_already_fits() {
        let mut pkt = vec![0u8; 100];
        pkt[0] = 0x45;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&[93, 184, 216, 34]);
        assert_eq!(adapt_inner_for_budget(&mut pkt, 100), None);
    }

    #[test]
    fn inner_budget_subtracts_the_frame_overhead_from_the_live_datagram_size() {
        assert_eq!(inner_budget(Some(1300), 83), 1217);
    }

    #[test]
    fn inner_budget_saturates_instead_of_underflowing_when_overhead_exceeds_the_datagram() {
        assert_eq!(inner_budget(Some(50), 83), 0);
    }

    #[test]
    fn inner_budget_defaults_to_u16_max_before_the_connection_negotiates_a_size() {
        assert_eq!(inner_budget(None, 83), u16::MAX - 83);
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn pq_inner_budget_sizes_from_the_data_frame_not_the_setup_bound() {
        // A /v2 DATA frame carries an empty pq_ct, so the exit's downlink budget
        // must subtract the small data-frame overhead, not the ~1174-byte setup
        // bound (which held the 1088-byte ML-KEM ciphertext). The setup bound
        // starved a 1452-byte path to a ~240-byte budget, so every real downlink
        // packet was reflected as frag-needed instead of sealed: a silent data
        // black-hole while the tunnel stayed Connected.
        assert!(
            inner_budget(
                Some(1452),
                warrenguard_multihop::MULTIHOP_FRAME_V2_DATA_MAX_OVERHEAD,
            ) > 1000,
            "the /v2 downlink budget must not be starved by the ~1 KB setup bound"
        );
    }
}
