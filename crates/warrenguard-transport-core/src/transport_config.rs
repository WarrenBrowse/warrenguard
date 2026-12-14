//! Quinn `TransportConfig` tuned for Warren.
//!
//! Centralizes the transport tuning levers:
//! - **BBR** congestion controller (vs default CUBIC).
//! - **MTU 1280** initial with DPLPMTUD probing upward.
//!   (Lowered from 1350 to defeat the cross-DC PMTU blackhole that
//!   stalled the server-side obfuscation mirror; cf.
//!   `warrenguard_config::TUNNEL_INITIAL_MTU` docstring.)
//! - **Receive windows** sized for BDP 1 Gbps × 50 ms RTT.
//! - **Idle timeout** 180 s. (Bumped from 60 s to absorb
//!   cross-DC backbone blips that fire `max_idle_timeout` on the
//!   blind-forwarded relay-to-exit hop; cf.
//!   `warrenguard_config::QUIC_MAX_IDLE_TIMEOUT_SECS` docstring.)
//! - **Stream limits** differ between client (10) and exit (100).
//!
//! Linux-only levers (UDP GSO/GRO, sendmmsg/recvmmsg) are automatic via
//! `quinn-udp` and need no `TransportConfig` configuration, except
//! **`enable_segmentation_offload(false)`** for cloud KVM/virtio NICs
//! that don't support hardware UDP segmentation
//! (`tx-udp-segmentation: off [fixed]` via `ethtool -k`). Without this
//! toggle, quinn-udp tries UDP_SEGMENT on the first packet, gets EIO, halts
//! and falls back, but logs a noisy WARN and loses a few packets during
//! the transition. With `--no-gso` on the client/exit binary, the attempt
//! is skipped entirely.

use std::sync::Arc;
use std::time::Duration;

use quinn::TransportConfig;
use quinn::congestion::{BbrConfig, ControllerFactory, CubicConfig, NewRenoConfig};
use quinn::{DatagramAqmConfig, DatagramBdpBufferConfig, IdleTimeout, MtuDiscoveryConfig, VarInt};
use warrenguard_config::{
    PADDED_INITIAL_MIN_SIZE, QUIC_DATAGRAM_RECV_BUFFER, QUIC_DATAGRAM_SEND_BUFFER,
    QUIC_DATAGRAM_SEND_BUFFER_EXIT, QUIC_KEEP_ALIVE_INTERVAL_SECS,
    QUIC_MAX_CONCURRENT_BIDI_STREAMS_CLIENT, QUIC_MAX_CONCURRENT_BIDI_STREAMS_EXIT,
    QUIC_MAX_CONCURRENT_UNI_STREAMS_EXIT, QUIC_MAX_IDLE_TIMEOUT_SECS, QUIC_RECV_WINDOW,
    QUIC_RECV_WINDOW_INBOUND, QUIC_SEND_WINDOW, QUIC_STREAM_RECV_WINDOW, TUNNEL_INITIAL_MTU,
    TUNNEL_MIN_MTU,
};

/// Common base for the client + exit transport configs. Applies BBR,
/// MTU, windows, idle timeout, keep-alive. Returns by value: the caller
/// then plugs the stream-limit setters and wraps in `Arc` before
/// handing the result to `ClientConfig::transport_config` or
/// `ServerConfig::transport_config`.
///
/// When `enable_gso == false`, disables UDP segmentation offload upfront
/// (useful on KVM/virtio NICs that lack hardware `UDP_SEGMENT`
/// support, otherwise quinn-udp tries, gets `EIO`, halts and falls back).
/// Congestion-controller selection for the A/B bench knobs. BBR stays
/// the production default; the env overrides exist so a real-WAN A/B
/// (BBR vs Cubic, initial-window sweep) does not require a rebuild per
/// hypothesis. All three choices are upstream-tested controllers that
/// stay loss-responsive; the knob can NOT select anything antisocial.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CcKind {
    Bbr,
    Cubic,
    NewReno,
}

/// Maps the `WARREN_CC` override string to a controller kind. Unknown
/// names fall back to the production default (BBR) so a typo can never
/// degrade a production deployment into an untested configuration. The
/// raw env read is owned by `warrenguard_config::knobs`; this stays pure for
/// the enum-mapping tests.
fn parse_cc_kind(cc: Option<&str>) -> CcKind {
    match cc.map(str::to_ascii_lowercase).as_deref() {
        Some("cubic") => CcKind::Cubic,
        Some("newreno") => CcKind::NewReno,
        Some("bbr") | None => CcKind::Bbr,
        Some(other) => {
            tracing::warn!(value = other, "unknown WARREN_CC, keeping BBR");
            CcKind::Bbr
        }
    }
}

/// Warren default congestion-controller initial window, in QUIC packets.
///
/// RFC 9001 recommends IW10 (10 packets). Upstream quinn ships BBR at 200
/// packets (`K_MAX_INITIAL_CONGESTION_WINDOW`), a ~240 KB first burst that
/// overruns a lossy last mile before any congestion feedback returns: the exact
/// shape of the bufferbloat stall. 32 packets keeps a brisk handshake ramp while
/// staying IW10-class. `WARREN_INITIAL_WINDOW` overrides it (any value > 0).
const DEFAULT_INITIAL_WINDOW_PACKETS: u64 = 32;

/// The Warren default initial window in bytes: [`DEFAULT_INITIAL_WINDOW_PACKETS`]
/// packets of the conservative QUIC datagram floor
/// ([`warrenguard_config::TUNNEL_MIN_MTU`], the same 1200 B unit quinn's
/// controllers meter their windows in). Derived rather than a literal so the
/// packet count is the single knob.
fn default_initial_window_bytes() -> u64 {
    DEFAULT_INITIAL_WINDOW_PACKETS * u64::from(warrenguard_config::TUNNEL_MIN_MTU)
}

/// Effective initial window for a fresh controller: the `WARREN_INITIAL_WINDOW`
/// override when set (already validated `> 0` by the knob registry), else the
/// Warren default. Every transport profile funnels through here via
/// [`apply_congestion_controller`], so the default applies uniformly to the
/// client, exit, relay, and multihop configs.
fn effective_initial_window(override_win: Option<u64>) -> u64 {
    override_win.unwrap_or_else(default_initial_window_bytes)
}

/// Builds the congestion-controller factory for `kind`, seeding its initial
/// window with `win`. The single construction site: the window is set exactly
/// once (never double-set against the controller's own default) and cannot skew
/// between controllers.
fn congestion_controller_factory(
    kind: CcKind,
    win: u64,
) -> Arc<dyn ControllerFactory + Send + Sync> {
    match kind {
        CcKind::Bbr => {
            let mut bbr = BbrConfig::default();
            bbr.initial_window(win);
            Arc::new(bbr)
        }
        CcKind::Cubic => {
            let mut cubic = CubicConfig::default();
            cubic.initial_window(win);
            Arc::new(cubic)
        }
        CcKind::NewReno => {
            let mut nr = NewRenoConfig::default();
            nr.initial_window(win);
            Arc::new(nr)
        }
    }
}

fn apply_congestion_controller(cfg: &mut TransportConfig) {
    let cc_env = warrenguard_config::knobs::cc_choice();
    let win_override = warrenguard_config::knobs::initial_window();
    let kind = parse_cc_kind(cc_env);
    let win = effective_initial_window(win_override);
    if cc_env.is_some() || win_override.is_some() {
        tracing::info!(?kind, initial_window = win, "transport CC override active");
    }
    cfg.congestion_controller_factory(congestion_controller_factory(kind, win));
}

/// Datagram send-buffer size: `WARREN_DG_SEND_BUF` (bytes) overrides the
/// production default for A/B benching. The instrumented run
/// proved the buffer is the exact birthplace of the "tunnel loss" the
/// inner TCP collapses on (exit app_tx vs wire dg_tx gap matched iperf
/// loss 1:1 during the BBR ramp), so its sizing is a first-class lever:
/// client side defaults to `QUIC_DATAGRAM_SEND_BUFFER` (4 MiB), the
/// server-side configs pass `QUIC_DATAGRAM_SEND_BUFFER_EXIT` (16 MiB).
/// Parsing / clamp (`> 0`, capped at 64 MiB) lives in the central knob
/// registry (`warrenguard_config::knobs`).
fn datagram_send_buffer_size(default: usize) -> usize {
    warrenguard_config::knobs::datagram_send_buffer(default)
}

/// Datagram send-queue AQM (CoDel) knobs. The deep 4/16 MiB send buffers
/// bound memory, but on a last mile slower than the offered load they hold
/// seconds of standing queue (16 MiB at 25 Mbps = 5.4 s) and every inner
/// flow multiplexed on the connection freezes behind it. The fork's
/// head-drop CoDel bounds queue latency at any link speed; these knobs are
/// the production kill switch (`WARREN_DG_AQM=0`) and the A/B levers for
/// target/interval, so a bad interaction on a real path can be disabled or
/// retuned without a rebuild.
fn apply_datagram_aqm(cfg: &mut TransportConfig) {
    apply_datagram_aqm_values(
        cfg,
        warrenguard_config::knobs::dg_aqm_enabled(),
        warrenguard_config::knobs::dg_aqm_target_ms(),
        warrenguard_config::knobs::dg_aqm_interval_ms(),
        warrenguard_config::knobs::dg_fq_queues(),
    );
}

/// How far the fork's per-flow datagram scheduler may reorder a connection's
/// datagrams, counted in datagrams.
///
/// Every sealed multihop frame carries a sequence number that the other side
/// checks against a 1024-wide anti-replay window
/// (`warrenguard_multihop::REPLAY_WINDOW_SIZE`), which discards a frame more
/// than the window behind the newest one it has received. Fair queueing sends
/// a sparse flow ahead of a bulk flow's backlog, so an unbounded scheduler
/// turns any backlog deeper than the window into authentic frames rejected as
/// too old. Three quarters of the window: the rest is left for reordering on
/// the path.
pub const DATAGRAM_MAX_REORDER: u64 = 768;

/// Pure seam of [`apply_datagram_aqm`], testable without the process
/// environment.
fn apply_datagram_aqm_values(
    cfg: &mut TransportConfig,
    enabled: bool,
    target_ms: u64,
    interval_ms: u64,
    flow_queues: usize,
) {
    if !enabled {
        cfg.datagram_send_aqm(None);
        return;
    }
    let mut aqm = DatagramAqmConfig::default();
    aqm.target(Duration::from_millis(target_ms))
        .interval(Duration::from_millis(interval_ms))
        .flow_queues(flow_queues)
        .max_reorder(Some(DATAGRAM_MAX_REORDER));
    cfg.datagram_send_aqm(Some(aqm));
}

/// BDP-adaptive datagram send-buffer sizing knobs. The fixed 4/16 MiB caps
/// are 1-2 orders of magnitude above a slow last mile's real BDP, so the
/// CoDel AQM had a deep standing queue to fight; the adaptation shrinks the
/// buffer toward `mult x` the path's measured BDP (BBR bandwidth x min_rtt)
/// so the queue the AQM polices stays shallow by construction. `WARREN_DG_BDP_BUF=0`
/// is the production kill switch (fixed sizing restored, WARREN_DG_SEND_BUF
/// stays the manual override/cap either way).
fn apply_bdp_buffer(cfg: &mut TransportConfig, default_floor: usize) {
    apply_bdp_buffer_values(
        cfg,
        warrenguard_config::knobs::dg_bdp_buf_enabled(),
        warrenguard_config::knobs::dg_bdp_mult(),
        effective_bdp_floor(
            warrenguard_config::knobs::dg_bdp_floor_override(),
            default_floor,
        ),
    );
}

/// One knob, both sides: an operator debugging a path pins the floor without
/// having to know which side of the tunnel picked which default, and absent an
/// override each side keeps its own.
///
/// Its own function rather than an inline `unwrap_or` so the rule is testable
/// without the process environment, which the per-side defaults are not.
#[must_use]
fn effective_bdp_floor(override_floor: Option<usize>, default_floor: usize) -> usize {
    override_floor.unwrap_or(default_floor)
}

/// Lower bound of the adaptive send buffer on a **client**, whose uplink is
/// whatever the member's line happens to be.
///
/// The adaptation aims at `WARREN_DG_BDP_MULT` times the measured BDP and may
/// never go under the floor, so the floor decides the buffer outright on every
/// path narrow enough that the target lands below it. The shared 1 MiB was that
/// on a ~1 Mbit/s uplink: roughly nine seconds of standing queue, which is the
/// bufferbloat the adaptation exists to remove, left in place on precisely the
/// link class it was written for (`incidents/2026-07-19-vpn-bufferbloat-lossy-lastmile.md`,
/// reproduced on a member's line in `incidents/2026-09-12-bufferbloat-fixed-probe-budget-reconnect-storm.md`).
///
/// 128 KiB is about a second on that line and still ~90 full datagrams, and it
/// only ever DECIDES anything below `128 KiB / mult` = 32 KiB of BDP, which a
/// 10 Mbit/s path passes at a 26 ms round trip. Everything faster keeps the
/// sizing it already had.
pub const CLIENT_DATAGRAM_BDP_FLOOR: usize = 128 * 1024;

/// Lower bound of the adaptive send buffer on an **exit or relay**.
///
/// A server egresses from a datacentre, where `mult x BDP` is always the larger
/// of the two, so this floor never decides a buffer size and stays where it has
/// been measured.
pub const SERVER_DATAGRAM_BDP_FLOOR: usize = 1024 * 1024;

/// Pure seam of [`apply_bdp_buffer`], testable without the process
/// environment.
fn apply_bdp_buffer_values(cfg: &mut TransportConfig, enabled: bool, mult: u64, floor: usize) {
    if !enabled {
        cfg.datagram_send_buffer_bdp(None);
        return;
    }
    let mut bdp = DatagramBdpBufferConfig::default();
    bdp.multiple(mult as f64).floor(floor);
    cfg.datagram_send_buffer_bdp(Some(bdp));
}

/// How long DPLPMTUD waits after a black-hole verdict before it probes again.
///
/// The verdict (quinn-proto `connection/mtud.rs`, `black_hole_detected` and
/// `finish_loss_burst`, pinned fork) fires after more than three loss bursts
/// made only of packets larger than [`TUNNEL_MIN_MTU`] with no packet that
/// large acknowledged after them, and resets the path MTU to that floor
/// (`on_black_hole_detected`). A queue that drops full-size packets while the
/// small ones fit produces it on a healthy path. At the floor the inner
/// budget is below 1200 bytes: a QUIC connection inside the tunnel cannot
/// send at all, and a system VPN client clamps its inner MSS and answers its
/// full-size inner packets with fragmentation-needed. quinn's one-minute
/// default (`config/transport.rs`, `impl Default for MtuDiscoveryConfig`)
/// held a healthy path there for a minute.
///
/// The cost of retrying soon, on a path whose MTU really dropped: each
/// search probes several sizes and retransmits a lost probe up to three
/// times (`MAX_PROBE_RETRANSMITS`), so a few to about ten lost probe
/// datagrams per search, one search per [`MTU_SEARCH_INTERVAL`].
pub const BLACK_HOLE_COOLDOWN: Duration = Duration::from_secs(2);

/// How long DPLPMTUD waits before searching again once a search ended. That
/// includes a search the fork ends early (`mtud.rs`, `on_probe_lost`) because
/// any ordinary packet was declared lost in the same pass as its probe:
/// quinn's ten-minute default made a search run just after a black-hole
/// verdict on a still lossy link leave the MTU at its floor for ten minutes.
pub const MTU_SEARCH_INTERVAL: Duration = Duration::from_secs(60);

/// The DPLPMTUD settings every Warren profile shares. `black_hole_recovery`
/// keeps the MTU a verdict dropped as the search's target until a search finds
/// it again, retrying on a doubling backoff from [`BLACK_HOLE_COOLDOWN`] to
/// [`MTU_SEARCH_INTERVAL`] instead of waiting the interval after the first
/// search that ends short (warren-quinn delta 11).
#[must_use]
fn warren_mtu_discovery() -> MtuDiscoveryConfig {
    let mut cfg = MtuDiscoveryConfig::default();
    cfg.black_hole_cooldown(BLACK_HOLE_COOLDOWN)
        .interval(MTU_SEARCH_INTERVAL)
        .black_hole_recovery(true);
    cfg
}

fn warren_transport_config_base_with_pad(enable_gso: bool, pad_to_mtu: bool) -> TransportConfig {
    let mut cfg = TransportConfig::default();
    apply_congestion_controller(&mut cfg);
    apply_datagram_aqm(&mut cfg);
    // The base serves every profile, so it takes the server floor and the two
    // client entry points lower it for their own side.
    apply_bdp_buffer(&mut cfg, SERVER_DATAGRAM_BDP_FLOOR);
    cfg.initial_mtu(TUNNEL_INITIAL_MTU)
        .min_mtu(TUNNEL_MIN_MTU)
        .mtu_discovery_config(Some(warren_mtu_discovery()))
        .stream_receive_window(VarInt::from_u32(QUIC_STREAM_RECV_WINDOW))
        .receive_window(VarInt::from_u32(QUIC_RECV_WINDOW))
        .send_window(QUIC_SEND_WINDOW)
        // Explicit datagram buffers, defaults
        // are dramatically under-sized for the 1+ Gbps target.
        .datagram_receive_buffer_size(Some(QUIC_DATAGRAM_RECV_BUFFER))
        .datagram_send_buffer_size(datagram_send_buffer_size(QUIC_DATAGRAM_SEND_BUFFER))
        .enable_segmentation_offload(enable_gso)
        // Keep the QUIC spin bit (RFC 9312 section 3.2) at a
        // constant 0 on every short header. The spin bit is a passive
        // RTT signal that an on-path observer can use to fingerprint
        // Warren tunnels or correlate them with the user's outer
        // traffic; opting out of `allow_spin` is the IETF-blessed way
        // to disable it.
        .allow_spin(false)
        .max_idle_timeout(Some(
            IdleTimeout::try_from(Duration::from_secs(QUIC_MAX_IDLE_TIMEOUT_SECS))
                .expect("idle timeout fits in VarInt"),
        ))
        // Keep-alive PINGs maintain the connection across NAT mapping
        // expiry and brief packet loss on a single path. Without this,
        // a quinn `Connection` dies silently after `max_idle_timeout` of
        // silence and the exit logs `pump session ended
        // error=read_datagram failed`.
        .keep_alive_interval(Some(Duration::from_secs(QUIC_KEEP_ALIVE_INTERVAL_SECS)))
        .pad_to_mtu(pad_to_mtu);
    cfg
}

fn warren_transport_config_base(enable_gso: bool) -> TransportConfig {
    warren_transport_config_base_with_pad(enable_gso, false)
}

/// Client-side keep-alive cadence. More aggressive than the shared
/// `QUIC_KEEP_ALIVE_INTERVAL_SECS` (20 s): a healthy session then never
/// goes more than ~5 s without an ACK-eliciting exchange, which is what
/// makes the short client idle timeout below safe.
const CLIENT_KEEP_ALIVE_INTERVAL_SECS: u64 = 5;

/// Client-side dead-peer detection bound - and, per RFC 9000 § 10.1,
/// the EFFECTIVE idle timeout of the whole connection: each endpoint
/// applies `min(its own limit, the peer's advertised limit)`, verified
/// in the vendored quinn-proto (`negotiate_max_idle_timeout` =
/// `cmp::min`, evaluated on BOTH endpoints). So the server's tolerant
/// 180 s `QUIC_MAX_IDLE_TIMEOUT_SECS` does NOT survive on connections
/// dialed with this config: the exit closes the session after 25 s of
/// silence exactly like the client does. There is no "server keeps its
/// mobile tolerance" asymmetry - configuring one is wire-impossible.
///
/// Assumed tradeoff, valid for desktop:
/// - GAIN: fast dead-exit detection. With 5 s keep-alives a healthy
///   session never goes ~25 s silent, and the live kill-the-exit test
///   measured a 38 s blackout with the shared 180 s values
///   vs ~25 s capped here; the supervisor then redials in ~30 ms.
/// - COST: any real >25 s radio silence (mobile doze suppressing
///   keep-alives, long suspend) closes the session on BOTH ends and
///   forces a redial on wake.
///
/// This is also the window in which a relay discovers a client that vanished
/// without a close, and so the window in which the exit stops holding a
/// downlink sender for it: `warrenguard-relay`'s `silent_client_reaping` test
/// measures both ends of that against the real transport.
///
/// Re-decide before a mobile client ships: either keep 25 s and
/// accept redial-on-wake, or raise the client idle timeout back up and
/// lean on the uplink dead-path watch (`WARREN_UPLINK_DEADPATH`)
/// for fast dead-exit detection instead. Changing the
/// value requires a real-network bench, which is why this constant is
/// documented rather than retuned.
///
/// Public because it is also the longest a live client connection can stay
/// silent: an exit that judges a peer dead on silence must wait at least
/// this long.
pub const CLIENT_MAX_IDLE_TIMEOUT_SECS: u64 = 25;

/// Applies the aggressive client-side dead-peer detection knobs
/// (see [`CLIENT_KEEP_ALIVE_INTERVAL_SECS`] /
/// [`CLIENT_MAX_IDLE_TIMEOUT_SECS`]).
///
/// When `idle_cover` is true, the fixed keep-alive
/// PING is DISABLED: the idle cover pump
/// (`warrenguard_pump::pump_bidirectional_with_idle_cover`) refreshes the
/// NAT mapping and resets the idle timeout with jittered, size-varied
/// dummies instead, removing the keep-alive beacon. The 25s idle timeout
/// still detects a dead exit (cover datagrams stop being acknowledged).
/// The caller MUST run the cover pump when this is set, or the
/// connection has no liveness mechanism beyond the idle timeout.
fn apply_client_liveness(cfg: &mut TransportConfig, idle_cover: bool) {
    let keep_alive = if idle_cover {
        None
    } else {
        Some(Duration::from_secs(CLIENT_KEEP_ALIVE_INTERVAL_SECS))
    };
    cfg.keep_alive_interval(keep_alive).max_idle_timeout(Some(
        IdleTimeout::try_from(Duration::from_secs(CLIENT_MAX_IDLE_TIMEOUT_SECS))
            .expect("idle timeout fits in VarInt"),
    ));
}

/// Warren **client** `TransportConfig`, GSO enabled (default).
///
/// Returned wrapped in `Arc` so the caller can plug it directly into
/// `quinn::ClientConfig::transport_config` without an extra allocation.
#[must_use]
pub fn warren_transport_config_client() -> Arc<TransportConfig> {
    warren_transport_config_client_with_gso(true)
}

/// Variant of the client transport config with explicit GSO toggle.
/// Pass `false` on KVM/virtio NICs.
#[must_use]
pub fn warren_transport_config_client_with_gso(enable_gso: bool) -> Arc<TransportConfig> {
    warren_transport_config_client_full(enable_gso, false, false)
}

/// Client transport config for idle cover. When
/// `idle_cover` is true the keep-alive PING is disabled; the caller MUST
/// run `warrenguard_pump::pump_bidirectional_with_idle_cover` so cover
/// traffic provides NAT refresh and liveness. With `idle_cover` false
/// this is identical to [`warren_transport_config_client_with_gso`].
#[must_use]
pub fn warren_transport_config_client_with_idle_cover(
    enable_gso: bool,
    idle_cover: bool,
) -> Arc<TransportConfig> {
    warren_transport_config_client_full(enable_gso, false, idle_cover)
}

/// Client transport config for a carrier socket that follows the host routing
/// table, where every other client profile assumes one pinned to a physical
/// link.
///
/// Such a socket leaves by whatever interface the host routes it through at
/// each dial, a system VPN's tunnel included, and that interface refuses any
/// datagram above its own MTU. Started at [`TUNNEL_INITIAL_MTU`], the dial
/// completes its handshake (the Initials are padded to
/// [`PADDED_INITIAL_MIN_SIZE`]) and stalls on its first full-size packet. The
/// black-hole detection does not rescue it where segmentation offload is on:
/// the kernel refuses the whole segmented batch, so every loss burst carries
/// the batch's short last packet and reads as ordinary loss. This profile
/// therefore starts at [`TUNNEL_MIN_MTU`], the payload every QUIC path
/// carries, and DPLPMTUD raises it within a few round trips to what the path
/// measures. The `WARREN_TUNNEL_INITIAL_MTU` knob does not apply here: it can
/// only lower a start to this floor.
///
/// `idle_cover` as in [`warren_transport_config_client_with_idle_cover`].
#[must_use]
pub fn warren_transport_config_client_routed(
    enable_gso: bool,
    idle_cover: bool,
) -> Arc<TransportConfig> {
    warren_transport_config_client_full_with_mtu(enable_gso, false, idle_cover, TUNNEL_MIN_MTU)
}

/// Full-option client transport config with GSO, pad_to_mtu and
/// idle-cover (keep-alive-disabled) toggles.
#[must_use]
pub fn warren_transport_config_client_full(
    enable_gso: bool,
    pad_to_mtu: bool,
    idle_cover: bool,
) -> Arc<TransportConfig> {
    warren_transport_config_client_full_with_mtu(
        enable_gso,
        pad_to_mtu,
        idle_cover,
        warrenguard_config::knobs::client_initial_mtu(),
    )
}

/// [`warren_transport_config_client_full`] with an explicit outer QUIC
/// `initial_mtu`. Lowering it below the default fits the handshake and datagrams
/// through a reduced path (a client nested inside a full-tunnel system VPN);
/// DPLPMTUD then probes upward from there. The Initial pad is the fixed
/// [`warrenguard_config::PADDED_INITIAL_MIN_SIZE`] (1200) floor, at or below the
/// lowered `initial_mtu`, so it never overflows the reduced path. The public
/// entry reads the [`warrenguard_config::knobs::client_initial_mtu`] knob; this
/// seam keeps the clamp testable without touching the process environment.
fn warren_transport_config_client_full_with_mtu(
    enable_gso: bool,
    pad_to_mtu: bool,
    idle_cover: bool,
    initial_mtu: u16,
) -> Arc<TransportConfig> {
    let mut cfg = warren_transport_config_base_with_pad(enable_gso, pad_to_mtu);
    apply_bdp_buffer(&mut cfg, CLIENT_DATAGRAM_BDP_FLOOR);
    apply_client_liveness(&mut cfg, idle_cover);
    cfg.initial_mtu(initial_mtu)
        .max_concurrent_bidi_streams(VarInt::from_u32(QUIC_MAX_CONCURRENT_BIDI_STREAMS_CLIENT))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        // Force the TLS ClientHello to span 2 Initial
        // QUIC packets in 2 UDP datagrams (obfuscation baseline).
        //
        // - `initial_crypto_first_fragment_size(Some(64))` caps the
        //   very first CRYPTO chunk to 64 bytes, which lands inside
        //   the ClientHello header (legacy version + random + early
        //   session-id bytes). Every TLS extension - including SNI -
        //   then lives in the *second* Initial packet, which Quinn
        //   emits in a separate UDP datagram once the first one is
        //   padded near the path MTU. A passive observer parsing
        //   either datagram in isolation cannot reconstruct the SNI
        //   extension (GFW SNI extractor, USENIX Security 2025).
        // - Pad each Initial to `PADDED_INITIAL_MIN_SIZE` (1200): the RFC 9000
        //   floor every major stack pads to, mimicry-neutral, and it fits
        //   nested/reduced-MTU paths where 1280 black-holes. A fixed floor at or
        //   below `initial_mtu` never overflows the reduced path (the pad-vs-MTU
        //   stall), so it is decoupled from the live `initial_mtu`.
        .initial_crypto_first_fragment_size(Some(64))
        .initial_datagram_min_size(PADDED_INITIAL_MIN_SIZE);
    Arc::new(cfg)
}

/// Warren **exit** `TransportConfig`: up to 100 concurrent streams (a single
/// client may open up to 100 streams on this session).
///
/// Mirrors the client-side obfuscation knobs
/// (`initial_crypto_first_fragment_size` + `initial_datagram_min_size`)
/// on the server side too, so the wire profile is symmetric: a
/// passive observer sees the ServerHello-bearing Initial coalesce
/// over ≥ 2 padded UDP datagrams, same as the ClientHello, defeating
/// the asymmetry that a stateful DPI could otherwise fingerprint.
/// Both knobs fire server-side since the fork bump to
/// `0.11.13-warren.2` (the historical `self.side.is_client()` guard
/// on the chunk-cap site was dropped; cf. `quinn_fork_patch.rs`).
/// The pad target is `PADDED_INITIAL_MIN_SIZE` (1200, the RFC 9000 floor) so a
/// server Initial stays below the Initial MTU and does not black-hole a
/// ServerHello on a nested/reduced-MTU path.
#[must_use]
pub fn warren_transport_config_exit() -> Arc<TransportConfig> {
    warren_transport_config_exit_with_gso(true)
}

/// Variant of the exit transport config with explicit GSO toggle.
#[must_use]
pub fn warren_transport_config_exit_with_gso(enable_gso: bool) -> Arc<TransportConfig> {
    warren_transport_config_exit_full(enable_gso, false)
}

/// Full-option exit transport config with GSO and pad_to_mtu toggles.
#[must_use]
pub fn warren_transport_config_exit_full(
    enable_gso: bool,
    pad_to_mtu: bool,
) -> Arc<TransportConfig> {
    let mut cfg = warren_transport_config_base_with_pad(enable_gso, pad_to_mtu);
    cfg.datagram_send_buffer_size(datagram_send_buffer_size(QUIC_DATAGRAM_SEND_BUFFER_EXIT))
        .max_concurrent_bidi_streams(VarInt::from_u32(QUIC_MAX_CONCURRENT_BIDI_STREAMS_EXIT))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        // Server-side mirror of the client pad knobs. See the
        // module-level doc.
        .initial_crypto_first_fragment_size(Some(64))
        .initial_datagram_min_size(PADDED_INITIAL_MIN_SIZE);
    inbound_receive_window(&mut cfg);
    Arc::new(cfg)
}

/// Warren **exit multi-hop inbound** `TransportConfig`: the config the
/// exit's `--multihop` termination listener serves to incoming dialers
/// (the relay-to-exit leg, and a direct 1-hop client).
///
/// Identical to [`warren_transport_config_exit`] **except the
/// Initial-padding knobs are omitted** - for the same reason
/// [`warren_transport_config_client_multihop_with_gso`] and
/// [`warren_transport_config_relay_outbound_multihop_with_gso`] omit
/// them: the multi-hop dial chain does not pre-negotiate the padded
/// frame size, and padding the ServerHello to 1280 B makes the
/// handshake stall whenever the path MTU dips below ~1308 B - which it
/// does on a long intercontinental relay-to-exit hop (e.g. DE↔SG),
/// where the padded ServerHello datagram is silently dropped and the
/// handshake never completes. The exit listener kept the padding by
/// oversight while the two dialer profiles already dropped it.
///
/// This is also the endpoint a browser reaches for the HTTP/3 proxy branch,
/// so unlike the other inbound profiles it grants the peer the unidirectional
/// stream credit an HTTP/3 client needs at the start of its connection
/// (`QUIC_MAX_CONCURRENT_UNI_STREAMS_EXIT`). Bench-gated 2026-09-21: the credit
/// is a transport parameter a Warren client never uses, and the interleaved
/// A/B on two Hetzner boxes showed the native tunnel within noise.
#[must_use]
pub fn warren_transport_config_exit_multihop_with_gso(enable_gso: bool) -> Arc<TransportConfig> {
    let mut cfg = warren_transport_config_base(enable_gso);
    cfg.datagram_send_buffer_size(datagram_send_buffer_size(QUIC_DATAGRAM_SEND_BUFFER_EXIT))
        .max_concurrent_bidi_streams(VarInt::from_u32(QUIC_MAX_CONCURRENT_BIDI_STREAMS_EXIT))
        .max_concurrent_uni_streams(VarInt::from_u32(QUIC_MAX_CONCURRENT_UNI_STREAMS_EXIT));
    no_keep_alive_toward_clients(&mut cfg);
    inbound_receive_window(&mut cfg);
    Arc::new(cfg)
}

/// Warren **relay inbound** `TransportConfig`: served to incoming Warren
/// clients dialing the relay.
///
/// Mirrors the exit-side profile (BBR, MTU 1280, idle, spin bit off,
/// 100 concurrent bidi streams) **including the obfuscation-baseline
/// Initial-padding knobs**. Those knobs were once reverted after the
/// cross-DC bench stalled with the 1500 B pad-vs-1350 B MTU
/// asymmetry. The bidirectional mirror is unlocked by
/// (a) `TUNNEL_INITIAL_MTU` at 1280, (b) padding to the
/// `PADDED_INITIAL_MIN_SIZE` (1200) RFC floor below it, and (c) bumping the
/// quinn-fork to `0.11.13-warren.2` so the chunk-cap site fires server-side
/// too. The resulting wire pattern is 2 padded Initials of ~1200 B
/// each, which satisfies obfuscation invariant I3 (≥ 2 datagrams) and
/// defeats the GFW SNI extractor while fitting any path-MTU floor.
#[must_use]
pub fn warren_transport_config_relay_inbound() -> Arc<TransportConfig> {
    warren_transport_config_relay_inbound_with_gso(true)
}

/// Variant of [`warren_transport_config_relay_inbound`] with explicit
/// GSO toggle. Pass `false` on KVM/virtio NICs.
#[must_use]
pub fn warren_transport_config_relay_inbound_with_gso(enable_gso: bool) -> Arc<TransportConfig> {
    let mut cfg = warren_transport_config_base(enable_gso);
    cfg.datagram_send_buffer_size(datagram_send_buffer_size(QUIC_DATAGRAM_SEND_BUFFER_EXIT))
        .max_concurrent_bidi_streams(VarInt::from_u32(QUIC_MAX_CONCURRENT_BIDI_STREAMS_EXIT))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        // Server-side mirror of the client pad knobs. See
        // `warren_transport_config_exit` doc.
        .initial_crypto_first_fragment_size(Some(64))
        .initial_datagram_min_size(PADDED_INITIAL_MIN_SIZE);
    no_keep_alive_toward_clients(&mut cfg);
    inbound_receive_window(&mut cfg);
    Arc::new(cfg)
}

/// Drops the periodic PING on a listener whose dialers all bring a liveness of
/// their own: a client leg carries a 5 s keep-alive (or the idle-cover pump,
/// when that beacon is deliberately traded for cover traffic), and a
/// relay-to-exit leg is dialed with the relay-outbound profile's own keep-alive.
/// This side never needs a PING to hold a connection up.
///
/// What it does need is to notice a peer that vanished without a close, and its
/// own PING works against that: RFC 9000 section 10.1 restarts the idle timer on
/// sending an ack-eliciting packet when none was outstanding since the last
/// packet received, so a 20 s beacon pushes dead-peer detection out to
/// beacon + idle timeout instead of the negotiated idle timeout. On the client
/// leg every one of those extra seconds is a second the exit keeps a downlink
/// sender registered for a client that is gone, writing its traffic into a hole.
/// Removing the beacon also removes a fixed-period server-side signature from an
/// otherwise silent connection.
fn no_keep_alive_toward_clients(cfg: &mut TransportConfig) {
    cfg.keep_alive_interval(None);
}

/// Grants an inbound peer [`QUIC_RECV_WINDOW_INBOUND`] of unread stream credit.
/// Datagrams, which carry the tunnel, are outside this window.
fn inbound_receive_window(cfg: &mut TransportConfig) {
    cfg.receive_window(VarInt::from_u32(QUIC_RECV_WINDOW_INBOUND));
}

/// Warren **multi-hop relay inbound** `TransportConfig`: identical to
/// [`warren_transport_config_relay_inbound_with_gso`] **except the
/// Initial-padding knobs** (`initial_crypto_first_fragment_size` +
/// `initial_datagram_min_size`) are **omitted**.
///
/// The non-multihop relay inbound profile pads the ServerHello (to the
/// `PADDED_INITIAL_MIN_SIZE` floor). On the multi-hop dial chain the client side
/// ([`warren_transport_config_client_multihop_with_gso`]) drops those
/// knobs, so the relay listener must drop them too: padding the ServerHello at
/// all can stall the handshake on a low-PMTU intercontinental relay-to-exit hop,
/// which the relay-facing leg can hit on a real network path. Mirror of the
/// exit-side
/// [`warren_transport_config_exit_multihop_with_gso`] reasoning, and the same
/// unidirectional stream credit, since the unified `:443` dispatcher serves
/// one profile to both roles.
#[must_use]
pub fn warren_transport_config_relay_inbound_multihop_with_gso(
    enable_gso: bool,
) -> Arc<TransportConfig> {
    let mut cfg = warren_transport_config_base(enable_gso);
    cfg.datagram_send_buffer_size(datagram_send_buffer_size(QUIC_DATAGRAM_SEND_BUFFER_EXIT))
        .max_concurrent_bidi_streams(VarInt::from_u32(QUIC_MAX_CONCURRENT_BIDI_STREAMS_EXIT))
        .max_concurrent_uni_streams(VarInt::from_u32(QUIC_MAX_CONCURRENT_UNI_STREAMS_EXIT));
    no_keep_alive_toward_clients(&mut cfg);
    inbound_receive_window(&mut cfg);
    Arc::new(cfg)
}

/// Warren **relay outbound** `TransportConfig`: used by the relay when
/// dialing an exit's QUIC server. Mirrors the client-side profile
/// (stream limits, Initial padding) so the wire signature of the
/// relay-to-exit dial is also Chrome-like.
#[must_use]
pub fn warren_transport_config_relay_outbound() -> Arc<TransportConfig> {
    warren_transport_config_relay_outbound_with_gso(true)
}

/// Variant of [`warren_transport_config_relay_outbound`] with explicit
/// GSO toggle.
#[must_use]
pub fn warren_transport_config_relay_outbound_with_gso(enable_gso: bool) -> Arc<TransportConfig> {
    let mut cfg = warren_transport_config_base(enable_gso);
    cfg.max_concurrent_bidi_streams(VarInt::from_u32(QUIC_MAX_CONCURRENT_BIDI_STREAMS_CLIENT))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .initial_crypto_first_fragment_size(Some(64))
        .initial_datagram_min_size(PADDED_INITIAL_MIN_SIZE);
    Arc::new(cfg)
}

/// Warren **multi-hop client** `TransportConfig`: the idle-cover-off form of
/// [`warren_transport_config_client_multihop_with_idle_cover`]. It carries the
/// Initial-padding knobs (`initial_datagram_min_size` + 64 B first CRYPTO chunk)
/// on the GFW-facing client-to-relay leg;
/// see that function's doc for why the SNI-split is safe here while the inbound
/// and relay-outbound multi-hop profiles must stay no-pad.
#[must_use]
pub fn warren_transport_config_client_multihop_with_gso(enable_gso: bool) -> Arc<TransportConfig> {
    warren_transport_config_client_multihop_with_idle_cover(enable_gso, false)
}

/// Multi-hop client config (client to relay hop, C1) with idle-cover
/// support. When `idle_cover` is true the keep-alive
/// PING on the client-to-relay connection is disabled; the caller MUST
/// run `warrenguard_pump::pump_bidirectional_with_idle_cover` on that
/// connection so cover provides NAT refresh and liveness. The relay to
/// exit hop (C2) is a separate connection with its own server-side
/// keep-alive and is unaffected. With `idle_cover` false this is
/// identical to [`warren_transport_config_client_multihop_with_gso`].
///
/// Unlike every other multi-hop profile, this one DOES carry the
/// Initial-padding knobs (`initial_crypto_first_fragment_size(64)` +
/// `initial_datagram_min_size(PADDED_INITIAL_MIN_SIZE)`). The client-to-relay leg
/// (C1) is the ONLY hop a GFW-class censor observes - the relay and exit sit
/// outside the censored region - so the SNI-split that defeats the QUIC SNI
/// extractor (USENIX Security 2025) must apply here. The multi-hop
/// stall risk is a SERVER-side problem: padding the *ServerHello*
/// is dropped on a low-PMTU intercontinental relay-to-exit
/// hop, which is why the inbound and relay-outbound multi-hop
/// profiles stay no-pad. The CLIENT padding its own ClientHello to the 1200 floor
/// is the exact mechanism
/// [`warren_transport_config_client_with_gso`] ships on the client-to-relay leg, and
/// the C1 first hop (user ISP to relay) is the same class of path as a
/// direct client-to-exit dial, so it carries no extra stall risk. The
/// relay answers C1 with an unpadded ServerHello (its inbound profile),
/// which never overflows a low-PMTU path.
#[must_use]
pub fn warren_transport_config_client_multihop_with_idle_cover(
    enable_gso: bool,
    idle_cover: bool,
) -> Arc<TransportConfig> {
    warren_transport_config_client_multihop_with_mtu(
        enable_gso,
        idle_cover,
        warrenguard_config::knobs::client_initial_mtu(),
    )
}

/// [`warren_transport_config_client_multihop_with_idle_cover`] with an explicit
/// outer QUIC `initial_mtu` for the GFW-facing client-to-relay leg. Same
/// nested-path rationale as [`warren_transport_config_client_full_with_mtu`]:
/// lowering the floor fits a reduced path while the Initial pad stays at the
/// fixed [`warrenguard_config::PADDED_INITIAL_MIN_SIZE`] floor below it. The
/// public entry reads the [`warrenguard_config::knobs::client_initial_mtu`]
/// knob; this seam keeps the clamp testable without the process environment.
fn warren_transport_config_client_multihop_with_mtu(
    enable_gso: bool,
    idle_cover: bool,
    initial_mtu: u16,
) -> Arc<TransportConfig> {
    let mut cfg = warren_transport_config_base(enable_gso);
    apply_bdp_buffer(&mut cfg, CLIENT_DATAGRAM_BDP_FLOOR);
    apply_client_liveness(&mut cfg, idle_cover);
    cfg.initial_mtu(initial_mtu)
        .max_concurrent_bidi_streams(VarInt::from_u32(QUIC_MAX_CONCURRENT_BIDI_STREAMS_CLIENT))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        // SNI-split on the GFW-facing client->relay leg. See the doc above
        // for why this is safe on the multi-hop client while the inbound
        // and relay-outbound multi-hop profiles must stay no-pad. The 1200 floor
        // sits at or below `initial_mtu`, so a nested-path client's lowered floor
        // never leaves an oversized ClientHello that the reduced path drops.
        .initial_crypto_first_fragment_size(Some(64))
        .initial_datagram_min_size(PADDED_INITIAL_MIN_SIZE);
    Arc::new(cfg)
}

/// Warren **multi-hop relay outbound** `TransportConfig`: identical
/// to [`warren_transport_config_relay_outbound_with_gso`] except the
/// Initial-padding knobs are **omitted**, for the same reason
/// as [`warren_transport_config_client_multihop_with_gso`].
#[must_use]
pub fn warren_transport_config_relay_outbound_multihop_with_gso(
    enable_gso: bool,
) -> Arc<TransportConfig> {
    let mut cfg = warren_transport_config_base(enable_gso);
    cfg.max_concurrent_bidi_streams(VarInt::from_u32(QUIC_MAX_CONCURRENT_BIDI_STREAMS_CLIENT))
        .max_concurrent_uni_streams(VarInt::from_u32(0));
    Arc::new(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_profile_probes_again_soon_after_a_black_hole_and_a_finished_search() {
        let profiles: [(&str, Arc<TransportConfig>); 16] = [
            ("client", warren_transport_config_client()),
            (
                "client_with_gso",
                warren_transport_config_client_with_gso(false),
            ),
            (
                "client_idle_cover",
                warren_transport_config_client_with_idle_cover(true, true),
            ),
            (
                "client_full",
                warren_transport_config_client_full(true, true, true),
            ),
            ("exit", warren_transport_config_exit()),
            (
                "exit_with_gso",
                warren_transport_config_exit_with_gso(false),
            ),
            ("exit_full", warren_transport_config_exit_full(true, true)),
            (
                "exit_multihop",
                warren_transport_config_exit_multihop_with_gso(true),
            ),
            ("relay_inbound", warren_transport_config_relay_inbound()),
            (
                "relay_inbound_with_gso",
                warren_transport_config_relay_inbound_with_gso(false),
            ),
            (
                "relay_inbound_multihop",
                warren_transport_config_relay_inbound_multihop_with_gso(true),
            ),
            ("relay_outbound", warren_transport_config_relay_outbound()),
            (
                "relay_outbound_with_gso",
                warren_transport_config_relay_outbound_with_gso(false),
            ),
            (
                "client_multihop",
                warren_transport_config_client_multihop_with_gso(true),
            ),
            (
                "client_multihop_idle_cover",
                warren_transport_config_client_multihop_with_idle_cover(true, true),
            ),
            (
                "relay_outbound_multihop",
                warren_transport_config_relay_outbound_multihop_with_gso(true),
            ),
        ];
        for (name, cfg) in profiles {
            let rendered = format!("{cfg:?}");
            assert!(
                rendered.contains("black_hole_cooldown: 2s"),
                "{name}: got {rendered}"
            );
            assert!(rendered.contains("interval: 60s"), "{name}: got {rendered}");
            assert!(
                rendered.contains("black_hole_recovery: true"),
                "{name}: got {rendered}"
            );
        }
    }

    #[test]
    fn client_pads_initial_to_1200_decoupled_from_initial_mtu() {
        // The padded Initial minimum is a fixed 1200 B (RFC 9000 floor, fits
        // nested/reduced-MTU paths where 1280 black-holes, matches current browser
        // Initials) and no longer tracks initial_mtu: a healthy path keeps the full
        // 1280 DPLPMTUD start MTU yet still pads Initials to 1200.
        let default_path =
            warren_transport_config_client_full_with_mtu(true, false, false, TUNNEL_INITIAL_MTU);
        let rendered = format!("{default_path:?}");
        assert!(
            rendered.contains("initial_mtu: 1280"),
            "the DPLPMTUD start MTU must stay 1280 on a healthy path, got: {rendered}"
        );
        assert!(
            rendered.contains("initial_datagram_min_size: 1200"),
            "the Initial pad must be the fixed 1200 floor, not 1280, got: {rendered}"
        );

        // A nested client only lowers the DPLPMTUD start MTU; the pad is already at
        // the 1200 floor, so it never exceeds the lowered MTU.
        let nested = warren_transport_config_client_full_with_mtu(true, false, false, 1200);
        let rendered = format!("{nested:?}");
        assert!(
            rendered.contains("initial_mtu: 1200"),
            "a nested path still lowers the outer QUIC start MTU, got: {rendered}"
        );
        assert!(
            rendered.contains("initial_datagram_min_size: 1200"),
            "the Initial pad stays 1200 on a nested path, got: {rendered}"
        );
    }

    #[test]
    fn a_routed_client_starts_at_the_floor_and_is_the_pinned_profile_otherwise() {
        for idle_cover in [false, true] {
            let routed = format!(
                "{:?}",
                warren_transport_config_client_routed(true, idle_cover)
            );
            assert!(
                routed.contains("initial_mtu: 1200"),
                "a socket the host may route into another tunnel starts at the size \
                 every path carries, got: {routed}"
            );
            let pinned = format!(
                "{:?}",
                warren_transport_config_client_full_with_mtu(
                    true,
                    false,
                    idle_cover,
                    TUNNEL_INITIAL_MTU
                )
            );
            assert_eq!(
                routed,
                pinned.replace("initial_mtu: 1280", "initial_mtu: 1200"),
                "the start MTU is the only difference from the pinned client profile"
            );
        }
    }

    #[test]
    fn multihop_client_pads_initial_to_1200_decoupled_from_initial_mtu() {
        let default_path =
            warren_transport_config_client_multihop_with_mtu(true, false, TUNNEL_INITIAL_MTU);
        let rendered = format!("{default_path:?}");
        assert!(rendered.contains("initial_mtu: 1280"), "got: {rendered}");
        assert!(
            rendered.contains("initial_datagram_min_size: 1200"),
            "the GFW-facing multihop client pad is the fixed 1200 floor, got: {rendered}"
        );

        let nested = warren_transport_config_client_multihop_with_mtu(true, false, 1200);
        let rendered = format!("{nested:?}");
        assert!(rendered.contains("initial_mtu: 1200"), "got: {rendered}");
        assert!(
            rendered.contains("initial_datagram_min_size: 1200"),
            "the multihop client pad stays 1200 on a nested path, got: {rendered}"
        );
    }

    #[test]
    fn exit_profile_pads_initial_to_1200() {
        // The server-side pad mirrors the client at the 1200 floor: 1280 would
        // black-hole a ServerHello on a nested/reduced-MTU path.
        let cfg = warren_transport_config_exit();
        let rendered = format!("{cfg:?}");
        assert!(
            rendered.contains("initial_datagram_min_size: 1200"),
            "the exit Initial pad must be 1200, not 1280, got: {rendered}"
        );
    }

    #[test]
    fn every_inbound_profile_grants_a_peer_little_unread_stream_credit() {
        // The tunnel rides datagrams and reads one setup stream: credit past
        // that is memory any peer can park on the node by writing on a stream
        // nobody reads. A client profile keeps its large window.
        let want = format!("receive_window: {QUIC_RECV_WINDOW_INBOUND}");
        for (name, cfg) in [
            ("exit", warren_transport_config_exit()),
            (
                "exit multihop",
                warren_transport_config_exit_multihop_with_gso(false),
            ),
            (
                "relay inbound",
                warren_transport_config_relay_inbound_with_gso(false),
            ),
            (
                "relay inbound multihop",
                warren_transport_config_relay_inbound_multihop_with_gso(false),
            ),
        ] {
            let rendered = format!("{cfg:?}");
            assert!(rendered.contains(&want), "{name}: got {rendered}");
        }
        let client = format!("{:?}", warren_transport_config_client());
        assert!(
            client.contains(&format!("receive_window: {QUIC_RECV_WINDOW}")),
            "got {client}"
        );
    }

    #[test]
    fn default_configs_carry_the_datagram_aqm() {
        // The AQM is the latency bound of the datagram queue on slow last
        // miles; it must be on by default on BOTH sides of the tunnel.
        for cfg in [
            warren_transport_config_client(),
            warren_transport_config_exit(),
        ] {
            let rendered = format!("{cfg:?}");
            assert!(
                rendered.contains("datagram_send_aqm: Some"),
                "AQM must default on, got: {rendered}"
            );
        }
    }

    #[test]
    fn datagram_aqm_off_renders_none() {
        let mut cfg = TransportConfig::default();
        apply_datagram_aqm_values(&mut cfg, false, 15, 100, 1024);
        let rendered = format!("{cfg:?}");
        assert!(
            rendered.contains("datagram_send_aqm: None"),
            "the kill switch must disable the AQM entirely, got: {rendered}"
        );
    }

    #[test]
    fn datagram_aqm_tuned_values_reach_the_config() {
        let mut cfg = TransportConfig::default();
        apply_datagram_aqm_values(&mut cfg, true, 25, 200, 128);
        let rendered = format!("{cfg:?}");
        assert!(
            rendered.contains("target: 25ms")
                && rendered.contains("interval: 200ms")
                && rendered.contains("flow_queues: 128"),
            "tuned AQM values must reach the transport config, got: {rendered}"
        );
    }

    #[test]
    fn datagram_aqm_bounds_reordering_inside_the_replay_window() {
        // Per-flow scheduling sends a sparse flow ahead of a bulk backlog; the
        // peer's 1024-wide anti-replay window rejects every frame left more
        // than the window behind, so the bound must reach the config on every
        // AQM path, whatever the other knobs say.
        for flow_queues in [1, 1024] {
            let mut cfg = TransportConfig::default();
            apply_datagram_aqm_values(&mut cfg, true, 15, 100, flow_queues);
            let rendered = format!("{cfg:?}");
            assert!(
                rendered.contains(&format!("max_reorder: Some({DATAGRAM_MAX_REORDER})")),
                "the reorder bound must reach the transport config, got: {rendered}"
            );
        }
    }

    #[test]
    fn datagram_fq_single_queue_fallback_reaches_the_config() {
        // WARREN_DG_FQ_QUEUES=1 is the per-flow-fairness A/B lever: it must
        // collapse the AQM to one shared queue (plain CoDel), not disable it.
        let mut cfg = TransportConfig::default();
        apply_datagram_aqm_values(&mut cfg, true, 15, 100, 1);
        let rendered = format!("{cfg:?}");
        assert!(
            rendered.contains("datagram_send_aqm: Some") && rendered.contains("flow_queues: 1"),
            "single-queue fallback must keep the AQM on, got: {rendered}"
        );
    }

    #[test]
    fn default_configs_carry_the_bdp_adaptive_buffer() {
        // The adaptive buffer is the root fix for the fixed-cap bufferbloat;
        // it must be on by default on BOTH sides of the tunnel.
        for cfg in [
            warren_transport_config_client(),
            warren_transport_config_exit(),
        ] {
            let rendered = format!("{cfg:?}");
            assert!(
                rendered.contains("datagram_send_buffer_bdp: Some"),
                "BDP-adaptive sizing must default on, got: {rendered}"
            );
        }
    }

    #[test]
    fn bdp_buffer_off_renders_none() {
        let mut cfg = TransportConfig::default();
        apply_bdp_buffer_values(&mut cfg, false, 4, 256 * 1024);
        let rendered = format!("{cfg:?}");
        assert!(
            rendered.contains("datagram_send_buffer_bdp: None"),
            "the kill switch must restore fixed sizing, got: {rendered}"
        );
    }

    #[test]
    fn bdp_buffer_tuned_values_reach_the_config() {
        let mut cfg = TransportConfig::default();
        apply_bdp_buffer_values(&mut cfg, true, 2, 128 * 1024);
        let rendered = format!("{cfg:?}");
        assert!(
            rendered.contains("multiple: 2.0") && rendered.contains("floor: 131072"),
            "tuned BDP-buffer values must reach the transport config, got: {rendered}"
        );
    }

    #[test]
    fn the_client_send_buffer_floor_sits_far_below_the_server_one() {
        // The floor is what the adaptive sizing may never shrink past, so on a
        // narrow last mile the floor IS the buffer and the adaptation is inert.
        // A 1 MiB floor on a 1 Mbit/s uplink is about nine seconds of standing
        // queue for the CoDel AQM to fight, on the exact link class the
        // adaptation was built for. A server egresses from a datacentre, where
        // four times the measured BDP is always the larger of the two, so the
        // floor there never decides anything and is left alone.
        let client = format!("{:?}", warren_transport_config_client());
        assert!(
            client.contains("floor: 131072"),
            "the client floor must be the narrow-last-mile one, got: {client}"
        );
        for cfg in [
            warren_transport_config_exit(),
            warren_transport_config_relay_inbound(),
            warren_transport_config_relay_outbound(),
        ] {
            let rendered = format!("{cfg:?}");
            assert!(
                rendered.contains("floor: 1048576"),
                "a server-side floor must be unchanged, got: {rendered}"
            );
        }
    }

    #[test]
    fn every_client_profile_takes_the_narrow_last_mile_floor() {
        // Both client entry points funnel through their own `_with_mtu` builder,
        // and a variant that kept the server floor would leave whichever tier
        // uses it on the old sizing with nothing to show for it.
        for cfg in [
            warren_transport_config_client(),
            warren_transport_config_client_with_idle_cover(true, true),
            warren_transport_config_client_full(true, true, false),
            warren_transport_config_client_multihop_with_gso(true),
            warren_transport_config_client_multihop_with_idle_cover(true, true),
        ] {
            let rendered = format!("{cfg:?}");
            assert!(
                rendered.contains("floor: 131072"),
                "every client profile must carry the client floor, got: {rendered}"
            );
        }
    }

    #[test]
    fn the_client_floor_stops_deciding_above_a_narrow_last_mile() {
        // The blast radius of the lower floor, stated as a number instead of a
        // hope: the floor only decides the buffer while `multiple x BDP` sits
        // under it, so every path with a larger BDP keeps exactly the sizing it
        // has today. At the shipped multiple that crossover is 32 KiB of BDP,
        // which a 10 Mbit/s path passes at a 26 ms round trip.
        let crossover =
            CLIENT_DATAGRAM_BDP_FLOOR as u64 / warrenguard_config::knobs::DG_BDP_MULT_DEFAULT;
        assert_eq!(crossover, 32 * 1024);
        // And the server side keeps a floor a datacentre BDP always clears, so
        // the two numbers stay the way round the profiles assume.
        assert_eq!(
            SERVER_DATAGRAM_BDP_FLOOR / CLIENT_DATAGRAM_BDP_FLOOR,
            8,
            "the client floor must stay the far lower of the two"
        );
    }

    #[test]
    fn the_operator_override_still_wins_on_both_sides() {
        // One knob, both sides. Absent an override each side keeps its own
        // default, which is the whole reason the knob became an Option.
        assert_eq!(
            effective_bdp_floor(None, CLIENT_DATAGRAM_BDP_FLOOR),
            CLIENT_DATAGRAM_BDP_FLOOR
        );
        assert_eq!(
            effective_bdp_floor(None, SERVER_DATAGRAM_BDP_FLOOR),
            SERVER_DATAGRAM_BDP_FLOOR
        );
        // An explicit value overrides whichever side asked.
        for default_floor in [CLIENT_DATAGRAM_BDP_FLOOR, SERVER_DATAGRAM_BDP_FLOOR] {
            assert_eq!(
                effective_bdp_floor(Some(256 * 1024), default_floor),
                256 * 1024
            );
        }
        // And it reaches the transport config rather than stopping at the seam.
        let mut cfg = TransportConfig::default();
        apply_bdp_buffer_values(&mut cfg, true, 4, effective_bdp_floor(Some(256 * 1024), 0));
        let rendered = format!("{cfg:?}");
        assert!(
            rendered.contains("floor: 262144"),
            "an explicit floor must reach the config, got: {rendered}"
        );
    }

    #[test]
    fn default_initial_window_is_32_packets_not_quinn_200() {
        // RFC 9001 IW10-class. Upstream quinn inherits BBR's 200-packet
        // (~240 KB at the 1200 B floor) initial burst; the Warren default caps
        // it at 32 packets so the very first send cannot overrun a lossy last
        // mile before any congestion feedback returns.
        let base = u64::from(warrenguard_config::TUNNEL_MIN_MTU);
        assert_eq!(default_initial_window_bytes(), 32 * base);
        assert_ne!(
            default_initial_window_bytes(),
            200 * base,
            "must not inherit quinn's 200-packet BBR default"
        );
    }

    #[test]
    fn client_and_exit_profiles_start_the_controller_at_32_packets() {
        // Every transport profile (client, exit, relay, multihop) funnels its
        // congestion controller through `congestion_controller_factory`. Assert
        // the default window reaching a freshly built controller is 32 packets
        // for each controller kind, with no override present.
        use std::time::Instant;
        let expected = 32 * u64::from(warrenguard_config::TUNNEL_MIN_MTU);
        let win = effective_initial_window(None);
        for kind in [CcKind::Bbr, CcKind::Cubic, CcKind::NewReno] {
            let factory = congestion_controller_factory(kind, win);
            let controller = factory.build(Instant::now(), warrenguard_config::TUNNEL_MIN_MTU);
            assert_eq!(
                controller.initial_window(),
                expected,
                "{kind:?} default initial window must be 32 packets, not quinn's 200"
            );
        }
    }

    #[test]
    fn initial_window_override_wins_over_the_default() {
        // The WARREN_INITIAL_WINDOW override (validated > 0 by the knob
        // registry) must take precedence over the Warren default.
        assert_eq!(effective_initial_window(Some(123_456)), 123_456);
        assert_eq!(
            effective_initial_window(None),
            default_initial_window_bytes()
        );
    }

    #[test]
    fn cc_kind_defaults_to_bbr_without_env() {
        assert_eq!(
            parse_cc_kind(None),
            CcKind::Bbr,
            "production default must stay BBR"
        );
    }

    #[test]
    fn cc_kind_selects_cubic_and_newreno_case_insensitive() {
        assert_eq!(parse_cc_kind(Some("cubic")), CcKind::Cubic);
        assert_eq!(parse_cc_kind(Some("CUBIC")), CcKind::Cubic);
        assert_eq!(parse_cc_kind(Some("newreno")), CcKind::NewReno);
        assert_eq!(parse_cc_kind(Some("bbr")), CcKind::Bbr);
    }

    #[test]
    fn cc_kind_unknown_name_falls_back_to_bbr() {
        // A typo in the env var must never silently select an untested
        // controller; it keeps the production default. The initial-window
        // parsing / clamp moved to `warrenguard_config::knobs` and is covered
        // by that crate's `parse_positive_u64_opt` tests.
        assert_eq!(parse_cc_kind(Some("vegas")), CcKind::Bbr);
    }

    // The exit-vs-client send-buffer sizing invariants are enforced at
    // compile time next to the const definitions in `warren-config`
    // (`const _: () = assert!(...)` guards).
    #[test]
    fn unified_dispatcher_profile_grants_the_uni_stream_credit_an_http3_client_needs() {
        // The `:443` inbound profile is the one a browser reaches for the
        // HTTP/3 proxy branch: it must let the peer open its control and QPACK
        // streams. Every other inbound profile keeps the credit at zero.
        let rendered = format!(
            "{:?}",
            warren_transport_config_exit_multihop_with_gso(false)
        );
        assert!(
            rendered.contains("max_concurrent_uni_streams: 8"),
            "got: {rendered}"
        );
        let relay = format!(
            "{:?}",
            warren_transport_config_relay_inbound_with_gso(false)
        );
        assert!(
            relay.contains("max_concurrent_uni_streams: 0"),
            "got: {relay}"
        );
    }
}
