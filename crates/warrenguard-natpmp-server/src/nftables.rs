//! Linux nftables backend for `warrenguard-natpmp-server` - DNAT injection
//! via `nft -f -` shell-out.
//!
//! ## Strategy
//!
//! Rather than dynamic rules, Warren uses **nftables maps**
//! (`type inet_service : ipv4_addr . inet_service`). Benefits:
//! - One static rule per protocol, never modified → no handle
//!   tracking, no `nft list` parsing (fragile and race-prone).
//! - O(1) atomic element add/remove.
//! - State queryable via `nft list map inet warren natpmp_tcp_dnat`.
//!
//! Available since nftables 1.0.0 (Debian 12+).
//!
//! ## Setup-time structure
//!
//! ```nft
//! destroy table inet warren
//! add table inet warren
//! add map inet warren natpmp_tcp_dnat { type inet_service : ipv4_addr . inet_service ; }
//! add map inet warren natpmp_udp_dnat { type inet_service : ipv4_addr . inet_service ; }
//! add chain inet warren prerouting_natpmp { type nat hook prerouting priority dstnat ; }
//! add rule inet warren prerouting_natpmp tcp dport @natpmp_tcp_dnat dnat ip to tcp dport map @natpmp_tcp_dnat
//! add rule inet warren prerouting_natpmp udp dport @natpmp_udp_dnat dnat ip to udp dport map @natpmp_udp_dnat
//! ```
//!
//! ## Per-allocation
//!
//! ```nft
//! add element inet warren natpmp_tcp_dnat { 49180 : 10.66.0.7 . 49180 }
//! delete element inet warren natpmp_tcp_dnat { 49180 }
//! ```

use std::future::Future;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::allocator::Allocator;
use crate::{Allocation, NatPmpError, PortForwardingBackend, Proto};

/// Default Warren table name - shared across the module.
pub const DEFAULT_TABLE: &str = "warren";
/// Default chain name.
pub const DEFAULT_CHAIN: &str = "prerouting_natpmp";

/// nftables map name for TCP mappings. Hardcoded - changes with the
/// schema.
const MAP_TCP: &str = "natpmp_tcp_dnat";
/// nftables map name for UDP mappings.
const MAP_UDP: &str = "natpmp_udp_dnat";

fn map_name(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => MAP_TCP,
        Proto::Udp => MAP_UDP,
    }
}

/// Generates the nft setup script: idempotent reset + create table +
/// maps + chain + rules.
///
/// **Idempotent reset**: `add table` (no-op if it exists, creates
/// otherwise) → `delete table` (definitely exists after the add) →
/// `add table` (recreates empty). This replaces `destroy table`,
/// which is rejected by the Debian 12 build of nftables 1.0.6 (the
/// keyword exists upstream since 1.0.0 but the Debian parser rejects
/// it - verified on `Linux 6.1.0-41-amd64`, `nftables v1.0.6 Lester
/// Gooch #5`).
///
/// **Map-based DNAT**: the rule uses `meta l4proto {tcp|udp} dnat ip
/// to tcp|udp dport map @<map>`. The matcher `tcp dport @<map>` on a
/// set/map is rejected by the Debian 12 parser (`Could not process
/// rule: Invalid argument`) - same root cause as the `destroy` case.
/// The `meta l4proto` pattern is semantically equivalent (the rule
/// only DNATs packets whose destination port is present in the map,
/// by construction of `dport map @<map>`) and accepted everywhere
/// since nftables 0.9.x.
///
/// `table` is typically `"warren"`, `chain` `"prerouting_natpmp"`.
///
/// `pfwd_daddr` scopes the DNAT to a dedicated forwarded-port IP (Port
/// Fail parade, Perfect Privacy 2015): when `Some(ip)`, each DNAT rule
/// only fires for packets whose destination address is `ip`, so forwarded
/// ports live on an address that is NOT the QUIC ingress endpoint and NOT
/// in the client's off-tunnel route-split bypass. A co-tenant probing the
/// forwarded port therefore transits the tunnel instead of leaking its
/// real IP off-tunnel. `None` keeps the legacy behaviour (DNAT on any
/// destination), used only for single-IP dev where separation is off.
#[must_use]
pub fn render_setup_script(table: &str, chain: &str, pfwd_daddr: Option<Ipv4Addr>) -> String {
    let daddr_match = pfwd_daddr
        .map(|ip| format!("ip daddr {ip} "))
        .unwrap_or_default();
    format!(
        "add table inet {table}\n\
         delete table inet {table}\n\
         add table inet {table}\n\
         add map inet {table} {MAP_TCP} {{ type inet_service : ipv4_addr . inet_service ; }}\n\
         add map inet {table} {MAP_UDP} {{ type inet_service : ipv4_addr . inet_service ; }}\n\
         add chain inet {table} {chain} {{ type nat hook prerouting priority dstnat ; }}\n\
         add rule inet {table} {chain} {daddr_match}meta l4proto tcp dnat ip to tcp dport map @{MAP_TCP}\n\
         add rule inet {table} {chain} {daddr_match}meta l4proto udp dnat ip to udp dport map @{MAP_UDP}\n"
    )
}

/// Default chain name for the Port Fail defense-in-depth guard.
pub const DEFAULT_PORTFAIL_GUARD_CHAIN: &str = "warren_portfail_guard";
/// Default set name holding the real (outer, 5-tuple) IPv4 of every
/// currently-connected subscriber.
pub const DEFAULT_CLIENT_REAL_IPS_SET: &str = "warren_client_real_ips";

/// Renders the setup for the Port Fail defense-in-depth guard (a companion to
/// the client-side route-split fix, protecting old clients during the
/// transition).
///
/// The guard drops packets whose SOURCE is the real IPv4 of a
/// currently-connected subscriber when they land on a forwarded port owned by
/// someone else. This is the server-side parade to the PIA / Perfect Privacy
/// "Port Fail" deanonymization: a co-tenant lured into probing another
/// subscriber's forwarded port on the exit IP would, on an old client whose
/// route-split is not yet narrowed to the ingress `/32`, leak its real address
/// off-tunnel. Dropping such packets on the exit closes that window.
///
/// It is deliberately NOT a "tunneled vs untunneled" filter: only the real IPs
/// of connected subscribers are in `set_name`, so a public Internet peer
/// (never in the set) reaches the forwarded port untouched and port forwarding
/// stays unrestricted.
///
/// Placement: a `filter` chain on the `forward` hook at priority `-10`, i.e.
/// AFTER prerouting DNAT (`dstnat`, -100) and BEFORE the default forward filter
/// (0). By the forward hook a forwarded-port packet has its destination
/// rewritten to the owner's inner pool IP, so matching `ip daddr <pool_cidr>`
/// selects exactly the forwarded-port traffic without needing a separate
/// port set (which the Debian nft parser rejects as a `dport @set` matcher).
///
/// Established flows are exempt, and that exemption is what keeps the match
/// narrow enough to be correct. `ip daddr <pool_cidr>` does NOT select only
/// forwarded-port traffic: it is equally the destination of the RETURN leg of
/// any connection the subscriber itself opened. So a subscriber reaching a
/// service hosted at its own public address (a home server, or anything behind
/// the same CGNAT address) would have every reply dropped, with the exit
/// forwarding the SYN, the far end answering, and the SYN-ACK never reaching
/// the tunnel. Port Fail is an unsolicited probe, which conntrack sees as
/// `new`, so exempting `established,related` costs the defence nothing.
///
/// Remaining, genuinely rare false positive: a connected subscriber opening a
/// NEW connection to a forwarded port on THIS exit from its own real IP
/// off-tunnel is still dropped. That one is not a deanonymization (the owner
/// already knows its own IP), only a reachability quirk.
#[must_use]
pub fn render_portfail_guard_setup(
    table: &str,
    guard_chain: &str,
    set_name: &str,
    pool_cidr: &str,
) -> String {
    format!(
        "add set inet {table} {set_name} {{ type ipv4_addr ; }}\n\
         add chain inet {table} {guard_chain} {{ type filter hook forward priority -10 ; policy accept ; }}\n\
         add rule inet {table} {guard_chain} ct state established,related accept\n\
         add rule inet {table} {guard_chain} ip saddr @{set_name} ip daddr {pool_cidr} drop\n"
    )
}

/// Default chain name for the optional same-exit-peer hairpin SNAT.
pub const DEFAULT_HAIRPIN_SNAT_CHAIN: &str = "warren_hairpin_snat";

/// Renders the optional hairpin SNAT (Layer 3 hygiene, off by default).
///
/// When a same-exit peer (inner pool IP `10.66.x`) reaches another
/// subscriber's forwarded port, the DNAT sends its packet BACK out the tunnel
/// to the owner, keeping the peer's inner `10.66.x` source (the egress
/// masquerade is `oifname != tun`, so it does not cover the hairpin path). This
/// masquerades that inner source to the tunnel gateway so the port owner does
/// not learn the peer's inner pool IP.
///
/// It is scoped to `ip saddr <pool_cidr> oifname "<tun_name>"`, so it fires
/// ONLY for hairpinned pool-internal sources: a PUBLIC Internet peer (not in
/// the pool) reaching the forwarded port keeps its real source IP, preserving
/// the port-forwarding feature untouched.
///
/// The gain is marginal (the `10.66.x` address is ephemeral and
/// non-identifying), which is why this is off by default and behind an opt-in
/// flag rather than always installed.
#[must_use]
pub fn render_hairpin_snat_setup(
    table: &str,
    chain: &str,
    pool_cidr: &str,
    tun_name: &str,
) -> String {
    format!(
        "add chain inet {table} {chain} {{ type nat hook postrouting priority srcnat ; policy accept ; }}\n\
         add rule inet {table} {chain} ip saddr {pool_cidr} oifname \"{tun_name}\" masquerade\n"
    )
}

/// Conntrack mark bit on every flow whose SOURCE a live mapping rewrote to its
/// public endpoint (outbound from the mapped inner socket).
pub const CT_MARK_MAPPED_SNAT: u32 = 0x0100_0000;
/// Conntrack mark bit on every flow whose DESTINATION a live mapping rewrote
/// (inbound to a forwarded port, from the internet or from the tunnel).
pub const CT_MARK_MAPPED_DNAT: u32 = 0x0200_0000;
/// Conntrack mark bit on a flow from a tunnel session to a forwarded port of
/// the same exit. The exit image's forward chain lets tunnel-to-tunnel
/// traffic through ONLY when it carries this bit, and its masquerade table
/// rewrites the source of such a flow when no mapping did, so the bit is the
/// whole coupling between the image and this daemon: nothing but the rules
/// [`render_bidirectional_setup`] installs ever sets it.
pub const CT_MARK_HAIRPIN: u32 = 0x0400_0000;

/// How long the source rewrite and the hairpin stay open after the daemon's
/// last liveness refresh. The daemon refreshes well inside it, so only a dead
/// or wedged daemon lets it lapse.
pub const DEFAULT_LIVENESS_TIMEOUT: Duration = Duration::from_secs(45);

const SNAT_MAP_TCP: &str = "natpmp_tcp_snat";
const SNAT_MAP_UDP: &str = "natpmp_udp_snat";
const LIVE_SET_TCP: &str = "natpmp_tcp_live";
const LIVE_SET_UDP: &str = "natpmp_udp_live";
const ALIVE_SET: &str = "natpmp_alive";

fn snat_map_name(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => SNAT_MAP_TCP,
        Proto::Udp => SNAT_MAP_UDP,
    }
}

fn live_set_name(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => LIVE_SET_TCP,
        Proto::Udp => LIVE_SET_UDP,
    }
}

/// Configuration of bidirectional mappings (off unless the exit opts in).
///
/// RFC 6886 section 3.3: "All NAT gateways MUST ensure that mappings, however
/// created, are bidirectional." With it, a socket holding a mapping leaves
/// from the mapping's public address and port for every destination, instead
/// of from a fresh random port per destination, and a session of the same
/// exit can reach a forwarded port (hairpin), seeing the caller's own mapping
/// as source when the caller sends from a mapped socket (RFC 4787 REQ-9a).
#[derive(Debug, Clone)]
pub struct BidirectionalMapping {
    /// The address forwarded ports answer on and mapped sockets leave from.
    /// It must be an address of this host: the DNAT is scoped to it.
    pub public_ip: Ipv4Addr,
    /// Tunnel interface name: only a flow arriving on it is a hairpin.
    pub tun_name: String,
    /// See [`DEFAULT_LIVENESS_TIMEOUT`].
    pub liveness_timeout: Duration,
}

impl BidirectionalMapping {
    /// Bidirectional mappings on `public_ip` for clients behind `tun_name`.
    #[must_use]
    pub fn new(public_ip: Ipv4Addr, tun_name: impl Into<String>) -> Self {
        Self {
            public_ip,
            tun_name: tun_name.into(),
            liveness_timeout: DEFAULT_LIVENESS_TIMEOUT,
        }
    }
}

/// Renders the chains and sets of bidirectional mappings, appended to the
/// table setup so they come and go in the same transaction as the DNAT maps.
///
/// Per mapping, three elements always change together:
/// - `natpmp_<proto>_dnat` (the existing inbound map);
/// - `natpmp_<proto>_snat`: inner address and port to public address and
///   port, looked up on the source of a NEW flow at postrouting, at a
///   priority ahead of the image's `masquerade fully-random` chain. Two nat
///   chains on one hook do not stack: the first to bind a translation wins,
///   so an unmapped socket, which this chain leaves alone, still reaches the
///   masquerade exactly as before;
/// - `natpmp_<proto>_live`: the whole 4-tuple, which the marking and guard
///   chains compare against a flow's conntrack tuples.
///
/// A flow a mapping translated is marked ([`CT_MARK_MAPPED_DNAT`],
/// [`CT_MARK_MAPPED_SNAT`]), and the forward guard drops any packet of a
/// marked flow whose mapping is no longer live. Conntrack keeps a flow's
/// translation for the life of the flow, so without it a flow opened through
/// a mapping would keep its public port after the release, and the next
/// tenant of the inner address, sending from the same port to the same peer,
/// would inherit it.
///
/// The source rewrite and the hairpin mark sit behind `natpmp_alive`, a set
/// whose element times out unless the daemon refreshes it
/// ([`render_liveness_refresh`]): a daemon that died leaves its table in the
/// kernel, and this is what returns the exit to today's behaviour.
#[must_use]
pub fn render_bidirectional_setup(table: &str, mapping: &BidirectionalMapping) -> String {
    let tun = &mapping.tun_name;
    let timeout = mapping.liveness_timeout.as_secs();
    let dnat = CT_MARK_MAPPED_DNAT;
    let snat = CT_MARK_MAPPED_SNAT;
    let hairpin = CT_MARK_HAIRPIN;
    let mut out = String::new();
    for proto in [Proto::Tcp, Proto::Udp] {
        out.push_str(&format!(
            "add map inet {table} {} {{ type ipv4_addr . inet_service : ipv4_addr . inet_service ; }}\n",
            snat_map_name(proto)
        ));
    }
    for proto in [Proto::Tcp, Proto::Udp] {
        out.push_str(&format!(
            "add set inet {table} {} {{ type ipv4_addr . inet_service . ipv4_addr . inet_service ; }}\n",
            live_set_name(proto)
        ));
    }
    out.push_str(&format!(
        "add set inet {table} {ALIVE_SET} {{ type inet_proto ; flags timeout ; }}\n\
         add element inet {table} {ALIVE_SET} {{ tcp timeout {timeout}s, udp timeout {timeout}s }}\n\
         add chain inet {table} natpmp_snat\n\
         add chain inet {table} postrouting_natpmp {{ type nat hook postrouting priority srcnat - 10 ; policy accept ; }}\n\
         add rule inet {table} postrouting_natpmp meta l4proto @{ALIVE_SET} jump natpmp_snat\n\
         add rule inet {table} natpmp_snat meta l4proto tcp snat ip to ip saddr . tcp sport map @{SNAT_MAP_TCP}\n\
         add rule inet {table} natpmp_snat meta l4proto udp snat ip to ip saddr . udp sport map @{SNAT_MAP_UDP}\n\
         add chain inet {table} natpmp_mark_dnat\n\
         add chain inet {table} natpmp_mark {{ type filter hook prerouting priority dstnat + 10 ; policy accept ; }}\n\
         add rule inet {table} natpmp_mark ct state new ct status dnat jump natpmp_mark_dnat\n"
    ));
    for proto in ["tcp", "udp"] {
        out.push_str(&format!(
            "add rule inet {table} natpmp_mark_dnat meta l4proto {proto} ct reply ip saddr . ct reply proto-src . ct original ip daddr . ct original proto-dst @natpmp_{proto}_live ct mark set ct mark or {dnat:#010x}\n"
        ));
    }
    out.push_str(&format!(
        "add rule inet {table} natpmp_mark_dnat iifname \"{tun}\" ct mark and {dnat:#010x} == {dnat:#010x} meta l4proto @{ALIVE_SET} ct mark set ct mark or {hairpin:#010x}\n\
         add chain inet {table} natpmp_mark_snat {{ type filter hook postrouting priority srcnat + 10 ; policy accept ; }}\n"
    ));
    for proto in ["tcp", "udp"] {
        out.push_str(&format!(
            "add rule inet {table} natpmp_mark_snat ct state new ct status snat meta l4proto {proto} ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst @natpmp_{proto}_live ct mark set ct mark or {snat:#010x}\n"
        ));
    }
    out.push_str(&format!(
        "add chain inet {table} natpmp_mapping_guard {{ type filter hook forward priority filter - 5 ; policy accept ; }}\n"
    ));
    for proto in ["tcp", "udp"] {
        out.push_str(&format!(
            "add rule inet {table} natpmp_mapping_guard ct mark and {dnat:#010x} == {dnat:#010x} meta l4proto {proto} ct reply ip saddr . ct reply proto-src . ct original ip daddr . ct original proto-dst != @natpmp_{proto}_live drop\n\
             add rule inet {table} natpmp_mapping_guard ct mark and {snat:#010x} == {snat:#010x} meta l4proto {proto} ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst != @natpmp_{proto}_live drop\n"
        ));
    }
    out
}

/// The three element bodies of one mapping, in DNAT, SNAT, live order.
fn mapping_elements(
    table: &str,
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    dnat_port: u16,
    public_ip: Ipv4Addr,
) -> [String; 3] {
    [
        format!(
            "element inet {table} {} {{ {external_port} : {internal_ip} . {dnat_port} }}",
            map_name(proto)
        ),
        format!(
            "element inet {table} {} {{ {internal_ip} . {dnat_port} : {public_ip} . {external_port} }}",
            snat_map_name(proto)
        ),
        format!(
            "element inet {table} {} {{ {internal_ip} . {dnat_port} . {public_ip} . {external_port} }}",
            live_set_name(proto)
        ),
    ]
}

/// Adds one bidirectional mapping: its DNAT, SNAT and live elements, in one
/// script so they appear together.
#[must_use]
pub fn render_add_mapping(
    table: &str,
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    dnat_port: u16,
    public_ip: Ipv4Addr,
) -> String {
    mapping_elements(
        table,
        proto,
        external_port,
        internal_ip,
        dnat_port,
        public_ip,
    )
    .iter()
    .map(|e| format!("add {e}\n"))
    .collect()
}

/// The three deletes of one bidirectional mapping, each on its own line, in
/// DNAT, SNAT, live order.
fn mapping_deletes(
    table: &str,
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    dnat_port: u16,
    public_ip: Ipv4Addr,
) -> [String; 3] {
    [
        format!("{}\n", render_delete_element(table, proto, external_port)),
        format!(
            "delete element inet {table} {} {{ {internal_ip} . {dnat_port} }}\n",
            snat_map_name(proto)
        ),
        format!(
            "delete element inet {table} {} {{ {internal_ip} . {dnat_port} . {public_ip} . {external_port} }}\n",
            live_set_name(proto)
        ),
    ]
}

/// Removes one bidirectional mapping: its three elements, in one script so
/// they disappear together. Fails if any of them is missing.
#[must_use]
pub fn render_delete_mapping(
    table: &str,
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    dnat_port: u16,
    public_ip: Ipv4Addr,
) -> String {
    mapping_deletes(
        table,
        proto,
        external_port,
        internal_ip,
        dnat_port,
        public_ip,
    )
    .concat()
}

/// Removes one bidirectional mapping whether or not its elements are present:
/// `add` (a no-op on an element that exists with the same data) then
/// `delete`. Used in the transaction that also installs a mapping, where a
/// missing element must not abort the install.
#[must_use]
pub fn render_absent_mapping(
    table: &str,
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    dnat_port: u16,
    public_ip: Ipv4Addr,
) -> String {
    format!(
        "{}{}",
        render_add_mapping(
            table,
            proto,
            external_port,
            internal_ip,
            dnat_port,
            public_ip
        ),
        render_delete_mapping(
            table,
            proto,
            external_port,
            internal_ip,
            dnat_port,
            public_ip
        )
    )
}

/// Restarts the liveness gate's timeout. A plain `add` of an element that
/// exists keeps its old expiry on some kernels, so the element is removed and
/// added again in one transaction.
#[must_use]
pub fn render_liveness_refresh(table: &str, timeout: Duration) -> String {
    let secs = timeout.as_secs();
    format!(
        "add element inet {table} {ALIVE_SET} {{ tcp, udp }}\n\
         delete element inet {table} {ALIVE_SET} {{ tcp, udp }}\n\
         add element inet {table} {ALIVE_SET} {{ tcp timeout {secs}s, udp timeout {secs}s }}\n"
    )
}

/// Renders the atomic script that replaces the connected-subscriber real-IP
/// set membership: `flush set` then one `add element` per IP. Applied via a
/// single `nft -f -`, so the swap is atomic (no window where a stale IP is
/// dropped or a new one is missed). An empty `ips` yields just the flush,
/// which empties the set so the guard drops nothing (fail-open when there is
/// nothing to protect).
#[must_use]
pub fn render_sync_client_ips(table: &str, set_name: &str, ips: &[Ipv4Addr]) -> String {
    let mut out = format!("flush set inet {table} {set_name}\n");
    for ip in ips {
        out.push_str(&format!("add element inet {table} {set_name} {{ {ip} }}\n"));
    }
    out
}

/// Generates the nft command to insert a mapping `external_port →
/// internal_ip:internal_port` for protocol `proto`.
#[must_use]
pub fn render_add_element(
    table: &str,
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    internal_port: u16,
) -> String {
    let m = map_name(proto);
    format!("add element inet {table} {m} {{ {external_port} : {internal_ip} . {internal_port} }}")
}

/// Generates the nft command to remove a mapping by external port +
/// proto.
#[must_use]
pub fn render_delete_element(table: &str, proto: Proto, external_port: u16) -> String {
    let m = map_name(proto);
    format!("delete element inet {table} {m} {{ {external_port} }}")
}

/// nft script execution abstraction. Production implements it as a
/// shell-out to `nft -f -` (see [`ShellNftExecutor`],
/// `cfg(target_os = "linux")`). Tests provide a mock that captures
/// the scripts.
pub trait NftExecutor: Send + Sync {
    /// Executes `script` (multi-line). Returns `Err(stderr)` on
    /// failure.
    fn run_script(&self, script: &str) -> impl Future<Output = Result<(), String>> + Send;
}

/// Port-forwarding backend that injects DNAT rules via nftables.
///
/// The internal `Allocator` handles abuse mitigations (cooldown,
/// anti-rotation, rate limit). This layer just orchestrates the nft
/// commands that translate each allocation into a kernel mapping.
///
/// `E` (the nft executor) stays generic to preserve monomorphization:
/// `NftablesBackend<ShellNftExecutor>` in Linux prod,
/// `NftablesBackend<Recorder>` in tests. The trait's RPITIT prevents
/// `Box<dyn NftExecutor>`, which is fine here.
pub struct NftablesBackend<E> {
    allocator: Arc<Allocator>,
    runner: Arc<E>,
    operations: Arc<tokio::sync::Mutex<()>>,
    table: String,
    chain: String,
    portfail_guard: Option<PortFailGuard>,
    bidirectional: Option<BidirectionalMapping>,
}

/// The port a mapping's DNAT forwards to. A client that does not bind a
/// specific local port sends `internal_port == 0`, and DNAT-ing to port 0 is a
/// black hole, so such a mapping forwards to the allocated external port
/// (public E to client:E). The stored allocation keeps `internal_port == 0`
/// so the RFC 6886 refresh key `(client_ip, internal_port, proto)` stays
/// stable.
fn dnat_port(alloc: &Allocation) -> u16 {
    if alloc.internal_port == 0 {
        alloc.external_port
    } else {
        alloc.internal_port
    }
}

/// Configuration for the optional Port Fail defense-in-depth guard (see
/// [`render_portfail_guard_setup`]). Off unless the exit deliberately enables
/// it during the client-migration transition.
#[derive(Debug, Clone)]
pub struct PortFailGuard {
    /// Name of the guard's `filter`/`forward` chain.
    pub chain: String,
    /// Name of the set holding connected subscribers' real IPv4s.
    pub set: String,
    /// Inner tunnel pool CIDR (e.g. `10.66.0.0/16`): a forwarded-port packet
    /// has its destination rewritten into this range by the DNAT, so matching
    /// it selects exactly the forwarded-port traffic post-DNAT.
    pub pool_cidr: String,
}

impl PortFailGuard {
    /// Guard with the default chain/set names and the given inner pool CIDR.
    #[must_use]
    pub fn new(pool_cidr: impl Into<String>) -> Self {
        Self {
            chain: DEFAULT_PORTFAIL_GUARD_CHAIN.to_string(),
            set: DEFAULT_CLIENT_REAL_IPS_SET.to_string(),
            pool_cidr: pool_cidr.into(),
        }
    }
}

/// Configuration for the optional same-exit-peer hairpin SNAT (see
/// [`render_hairpin_snat_setup`]). Off by default (marginal gain).
#[derive(Debug, Clone)]
pub struct HairpinSnat {
    /// Name of the hairpin postrouting/srcnat chain.
    pub chain: String,
    /// Inner tunnel pool CIDR whose hairpinned sources are masked.
    pub pool_cidr: String,
    /// Tunnel interface name (the hairpin is `oifname "<tun>"`).
    pub tun_name: String,
}

impl HairpinSnat {
    /// Hairpin SNAT with the default chain name and the given pool CIDR + tun.
    #[must_use]
    pub fn new(pool_cidr: impl Into<String>, tun_name: impl Into<String>) -> Self {
        Self {
            chain: DEFAULT_HAIRPIN_SNAT_CHAIN.to_string(),
            pool_cidr: pool_cidr.into(),
            tun_name: tun_name.into(),
        }
    }
}

impl<E: NftExecutor + 'static> NftablesBackend<E> {
    /// Builds a backend with the given runner, executing the setup
    /// script (destroy + create table/maps/chain/rules) immediately.
    /// DNAT is unscoped (any destination); prefer [`Self::with_pfwd_ip`]
    /// in production to pin forwarded ports to a dedicated egress IP.
    ///
    /// # Errors
    ///
    /// Returns [`NatPmpError::Backend`] if `nft` fails (kernel
    /// without nat support, missing permissions, invalid syntax,
    /// ...).
    pub async fn new(runner: Arc<E>) -> Result<Self, NatPmpError> {
        Self::with_names(runner, DEFAULT_TABLE, DEFAULT_CHAIN, None, None, None).await
    }

    /// Builds a backend whose DNAT is scoped to `pfwd_ip` (optional dual-IP
    /// hardening): forwarded ports only answer on the dedicated
    /// forwarded-port address, never the QUIC ingress endpoint.
    ///
    /// # Errors
    ///
    /// See [`Self::new`].
    pub async fn with_pfwd_ip(
        runner: Arc<E>,
        pfwd_ip: Option<Ipv4Addr>,
    ) -> Result<Self, NatPmpError> {
        Self::with_names(runner, DEFAULT_TABLE, DEFAULT_CHAIN, pfwd_ip, None, None).await
    }

    /// Builds a backend with the optional DNAT scope AND the optional Port
    /// Fail defense-in-depth guard (connected-subscriber real-IP drop). The
    /// guard set + chain + rule are installed as part of the same atomic
    /// setup script.
    ///
    /// # Errors
    ///
    /// See [`Self::new`].
    pub async fn with_pfwd_ip_and_guard(
        runner: Arc<E>,
        pfwd_ip: Option<Ipv4Addr>,
        portfail_guard: Option<PortFailGuard>,
    ) -> Result<Self, NatPmpError> {
        Self::with_names(
            runner,
            DEFAULT_TABLE,
            DEFAULT_CHAIN,
            pfwd_ip,
            portfail_guard,
            None,
        )
        .await
    }

    /// Builds a backend with the optional DNAT scope, the optional Port Fail
    /// guard, AND the optional same-exit-peer hairpin SNAT. All are installed
    /// in one atomic setup script.
    ///
    /// # Errors
    ///
    /// See [`Self::new`].
    pub async fn with_options(
        runner: Arc<E>,
        pfwd_ip: Option<Ipv4Addr>,
        portfail_guard: Option<PortFailGuard>,
        hairpin_snat: Option<HairpinSnat>,
    ) -> Result<Self, NatPmpError> {
        Self::with_names(
            runner,
            DEFAULT_TABLE,
            DEFAULT_CHAIN,
            pfwd_ip,
            portfail_guard,
            hairpin_snat,
        )
        .await
    }

    /// Variant with custom table/chain names (useful to colocate
    /// several warren-* on the same host, e.g. dev + prod), an
    /// optional forwarded-port destination scope, the optional Port Fail
    /// defense-in-depth guard, and the optional hairpin SNAT.
    ///
    /// # Errors
    ///
    /// See [`Self::new`].
    pub async fn with_names(
        runner: Arc<E>,
        table: &str,
        chain: &str,
        pfwd_ip: Option<Ipv4Addr>,
        portfail_guard: Option<PortFailGuard>,
        hairpin_snat: Option<HairpinSnat>,
    ) -> Result<Self, NatPmpError> {
        Self::build(
            runner,
            table,
            chain,
            pfwd_ip,
            portfail_guard,
            hairpin_snat,
            None,
        )
        .await
    }

    /// Builds a backend whose mappings are bidirectional (see
    /// [`BidirectionalMapping`]), with the optional Port Fail guard.
    ///
    /// The DNAT is scoped to `bidirectional.public_ip`, the address mapped
    /// sockets leave from: left unscoped, a session's packet to ANY internet
    /// host on a port number someone forwards here would be DNATed to that
    /// port's owner. In dual-IP mode pass the dedicated forwarded-port
    /// address. The Layer 3 [`HairpinSnat`] is not offered here: the exit
    /// image rewrites the source of an unmapped hairpin with a fully random
    /// port, which a port-preserving masquerade at the same priority would
    /// race.
    ///
    /// # Errors
    ///
    /// See [`Self::new`].
    pub async fn with_bidirectional(
        runner: Arc<E>,
        portfail_guard: Option<PortFailGuard>,
        bidirectional: BidirectionalMapping,
    ) -> Result<Self, NatPmpError> {
        let scope = Some(bidirectional.public_ip);
        Self::build(
            runner,
            DEFAULT_TABLE,
            DEFAULT_CHAIN,
            scope,
            portfail_guard,
            None,
            Some(bidirectional),
        )
        .await
    }

    async fn build(
        runner: Arc<E>,
        table: &str,
        chain: &str,
        pfwd_ip: Option<Ipv4Addr>,
        portfail_guard: Option<PortFailGuard>,
        hairpin_snat: Option<HairpinSnat>,
        bidirectional: Option<BidirectionalMapping>,
    ) -> Result<Self, NatPmpError> {
        let mut setup = render_setup_script(table, chain, pfwd_ip);
        // Append the optional guard/hairpin to the SAME script so the table
        // reset in render_setup_script and these extra chains apply atomically:
        // a separate second call could observe the table between the two.
        if let Some(guard) = portfail_guard.as_ref() {
            setup.push_str(&render_portfail_guard_setup(
                table,
                &guard.chain,
                &guard.set,
                &guard.pool_cidr,
            ));
        }
        // The hairpin SNAT is fully applied at setup (no runtime sync needed,
        // unlike the guard's dynamic set), so it is consumed here, not stored.
        if let Some(hairpin) = hairpin_snat.as_ref() {
            setup.push_str(&render_hairpin_snat_setup(
                table,
                &hairpin.chain,
                &hairpin.pool_cidr,
                &hairpin.tun_name,
            ));
        }
        if let Some(mapping) = bidirectional.as_ref() {
            setup.push_str(&render_bidirectional_setup(table, mapping));
        }
        runner
            .run_script(&setup)
            .await
            .map_err(NatPmpError::Backend)?;
        Ok(Self {
            allocator: Arc::new(Allocator::new()),
            runner,
            operations: Arc::new(tokio::sync::Mutex::new(())),
            table: table.to_string(),
            chain: chain.to_string(),
            portfail_guard,
            bidirectional,
        })
    }

    /// Restarts the timeout that keeps the source rewrite and the hairpin
    /// open. The exit calls it periodically, well inside
    /// [`BidirectionalMapping::liveness_timeout`]. A no-op returning `Ok(())`
    /// when mappings are not bidirectional.
    ///
    /// # Errors
    ///
    /// Returns [`NatPmpError::Backend`] if the `nft` refresh fails.
    pub async fn refresh_liveness(&self) -> Result<(), NatPmpError> {
        let Some(mapping) = self.bidirectional.as_ref() else {
            return Ok(());
        };
        let script = render_liveness_refresh(&self.table, mapping.liveness_timeout);
        self.runner
            .run_script(&script)
            .await
            .map_err(NatPmpError::Backend)
    }

    /// Replaces the Port Fail guard's connected-subscriber real-IP set with
    /// `ips` (flush + re-add, atomic). A no-op returning `Ok(())` when the
    /// guard is not configured, so the caller's periodic maintainer can call
    /// it unconditionally.
    ///
    /// # Errors
    ///
    /// Returns [`NatPmpError::Backend`] if the `nft` sync fails.
    pub async fn sync_portfail_guard_ips(&self, ips: &[Ipv4Addr]) -> Result<(), NatPmpError> {
        let Some(guard) = self.portfail_guard.as_ref() else {
            return Ok(());
        };
        let script = render_sync_client_ips(&self.table, &guard.set, ips);
        self.runner
            .run_script(&script)
            .await
            .map_err(NatPmpError::Backend)
    }

    /// Access to the internal allocator (useful for metrics and
    /// tests).
    #[must_use]
    pub fn allocator(&self) -> &Arc<Allocator> {
        &self.allocator
    }

    /// Currently used table name. Useful for operators inspecting via
    /// `nft list table inet <name>`.
    #[must_use]
    pub fn table(&self) -> &str {
        &self.table
    }

    /// Chain name.
    #[must_use]
    pub fn chain(&self) -> &str {
        &self.chain
    }

    /// Allocate with an injectable `now`, so a caller (tests, future
    /// ops tooling) can drive the allocator's lazy expiry sweep
    /// deterministically and observe that the matching nftables
    /// elements are torn down. Production goes through the
    /// [`PortForwardingBackend::allocate`] trait method, which pins
    /// `now` to `Instant::now()`. Both share [`Self::allocate_at`]'s
    /// body via this method.
    ///
    /// # Errors
    ///
    /// See [`NatPmpError`]. A failed `add element` rolls the new
    /// allocation back in the allocator; failed teardown of evicted
    /// elements is logged but does not fail the allocation (the entry
    /// is gone from the allocator regardless).
    pub fn allocate_at(
        &self,
        client_ip: Ipv4Addr,
        proto: Proto,
        internal_port: u16,
        suggested_external_port: u16,
        lifetime: Duration,
        now: Instant,
    ) -> impl Future<Output = Result<Allocation, NatPmpError>> + Send {
        let allocator = Arc::clone(&self.allocator);
        let runner = Arc::clone(&self.runner);
        let operations = Arc::clone(&self.operations);
        let table = self.table.clone();
        let public_ip = self.bidirectional.as_ref().map(|m| m.public_ip);
        let lifetime_secs = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
        async move {
            let _operation = operations.lock().await;
            // 1. Reserve a port in the Allocator (abuse mitigations
            // applied). `allocate_at_collecting` also surfaces every
            // entry it removed as a side effect: expired mappings
            // swept lazily, and a stale same-tuple mapping reclaimed on
            // refresh (e.g. the client changed its suggested external
            // port). Those removals must be mirrored into the kernel or
            // their DNAT element leaks - the desync this fixes.
            let outcome = allocator.allocate_at_collecting(
                client_ip,
                proto,
                internal_port,
                suggested_external_port,
                lifetime_secs,
                now,
            );

            if let Some(public_ip) = public_ip {
                return apply_bidirectional(
                    allocator.as_ref(),
                    runner.as_ref(),
                    &table,
                    public_ip,
                    outcome,
                )
                .await;
            }

            // 2. Tear down the nft element of every evicted mapping
            // FIRST and UNCONDITIONALLY - before surfacing the
            // allocation result below, so a `RateLimited` /
            // `QuotaExceeded` / `Exhausted` failure cannot skip it. The
            // allocator has already removed these entries from `active`,
            // so any path that drops them without a kernel delete leaks
            // their DNAT element (the desync `evicted` exists to fix).
            // Ordering vs. the add (step 3) also matters: a refresh that
            // keeps the same external port surfaces that port as
            // evicted, so delete-then-add leaves the (possibly
            // re-targeted) element correct; add-then-delete would wipe
            // the freshly added element. A delete failure is logged but
            // not fatal: the allocator already dropped the entry, and a
            // residual kernel element is reclaimed on the next allocate
            // that reuses the port.
            for ev in &outcome.evicted {
                let del = render_delete_element(&table, ev.proto, ev.external_port);
                if let Err(stderr) = runner.run_script(&del).await {
                    tracing::warn!(
                        error = %stderr,
                        external_port = ev.external_port,
                        "nft delete element for evicted mapping failed; DNAT rule may linger"
                    );
                }
            }

            // Evicted entries are now torn down on every path. Surface
            // the allocation result; on failure we return here, having
            // already cleaned up the kernel state above.
            let alloc = outcome.result?;

            // 3. Inject the nftables rule for the new allocation. If
            // injection fails, roll back the Allocator to avoid leaking
            // a phantom mapping that nothing routes to.
            let script = install_script(&table, None, &alloc);
            if let Err(stderr) = runner.run_script(&script).await {
                // A timed-out nft process may have applied the add before its
                // result was lost. Remove that possible rule before freeing the
                // port for another client.
                let cleanup = render_delete_element(&table, proto, alloc.external_port);
                if runner.run_script(&cleanup).await.is_ok() {
                    allocator.release(&alloc);
                } else {
                    tracing::error!(
                        "uncertain nft add could not be cleaned up; port remains reserved"
                    );
                }
                return Err(NatPmpError::Backend(stderr));
            }
            Ok(alloc)
        }
    }
}

impl<E: NftExecutor + 'static> PortForwardingBackend for NftablesBackend<E> {
    fn allocate(
        &self,
        client_ip: Ipv4Addr,
        proto: Proto,
        internal_port: u16,
        suggested_external_port: u16,
        lifetime: Duration,
    ) -> impl Future<Output = Result<Allocation, NatPmpError>> + Send {
        self.allocate_at(
            client_ip,
            proto,
            internal_port,
            suggested_external_port,
            lifetime,
            Instant::now(),
        )
    }

    fn release(&self, alloc: &Allocation) -> impl Future<Output = Result<(), NatPmpError>> + Send {
        let allocator = Arc::clone(&self.allocator);
        let runner = Arc::clone(&self.runner);
        let operations = Arc::clone(&self.operations);
        let table = self.table.clone();
        let public_ip = self.bidirectional.as_ref().map(|m| m.public_ip);
        let alloc = alloc.clone();
        async move {
            let _operation = operations.lock().await;
            // Keep the port reserved until the kernel rule is gone. Releasing
            // RAM after a failed delete could hand a still-forwarded port to
            // another client.
            let script = removal_script(&table, public_ip, &alloc);
            runner
                .run_script(&script)
                .await
                .map_err(|e| removal_error(public_ip, e))?;
            allocator.release(&alloc);
            Ok(())
        }
    }

    fn release_by_client(
        &self,
        client_ip: Ipv4Addr,
        internal_port: u16,
        proto: Proto,
    ) -> impl Future<Output = Result<bool, NatPmpError>> + Send {
        let allocator = Arc::clone(&self.allocator);
        let runner = Arc::clone(&self.runner);
        let operations = Arc::clone(&self.operations);
        let table = self.table.clone();
        let public_ip = self.bidirectional.as_ref().map(|m| m.public_ip);
        async move {
            let _operation = operations.lock().await;
            let Some(alloc) = allocator.snapshot_active().into_iter().find(|alloc| {
                alloc.internal_ip == client_ip
                    && alloc.internal_port == internal_port
                    && alloc.proto == proto
            }) else {
                return Ok(false);
            };
            let script = removal_script(&table, public_ip, &alloc);
            runner
                .run_script(&script)
                .await
                .map_err(|e| removal_error(public_ip, e))?;
            allocator.release(&alloc);
            Ok(true)
        }
    }

    fn rate_limit_status(&self, client_ip: Ipv4Addr) -> crate::protocol::RateLimitInfo {
        self.allocator.rate_limit_status(client_ip)
    }

    fn restore(&self, entries: Vec<Allocation>) -> impl Future<Output = Vec<Allocation>> + Send {
        let allocator = Arc::clone(&self.allocator);
        let runner = Arc::clone(&self.runner);
        let operations = Arc::clone(&self.operations);
        let table = self.table.clone();
        let public_ip = self.bidirectional.as_ref().map(|m| m.public_ip);
        async move {
            let _operation = operations.lock().await;
            let mut live = Vec::new();
            for alloc in allocator.restore(entries) {
                let script = install_script(&table, public_ip, &alloc);
                if let Err(stderr) = runner.run_script(&script).await {
                    // Drop only this slot, WITHOUT arming a cooldown:
                    // nothing routes to it, so the owner's fresh
                    // re-request must be able to grab it back at once,
                    // and the pair's other leg (restored separately)
                    // must not be collaterally evicted.
                    allocator.take_active_for_slot(alloc.external_port, alloc.proto);
                    tracing::warn!(
                        error = %redacted(public_ip, stderr),
                        external_port = alloc.external_port,
                        "nft add element failed on restore; entry dropped"
                    );
                    continue;
                }
                live.push(alloc);
            }
            live
        }
    }
}

/// The script that installs `alloc` in the kernel: its DNAT element alone, or
/// with its source rewrite when mappings are bidirectional (`public_ip`).
fn install_script(table: &str, public_ip: Option<Ipv4Addr>, alloc: &Allocation) -> String {
    match public_ip {
        Some(public_ip) => render_add_mapping(
            table,
            alloc.proto,
            alloc.external_port,
            alloc.internal_ip,
            dnat_port(alloc),
            public_ip,
        ),
        None => render_add_element(
            table,
            alloc.proto,
            alloc.external_port,
            alloc.internal_ip,
            dnat_port(alloc),
        ),
    }
}

/// The script that removes `alloc` from the kernel, the counterpart of
/// [`install_script`].
fn removal_script(table: &str, public_ip: Option<Ipv4Addr>, alloc: &Allocation) -> String {
    match public_ip {
        Some(public_ip) => render_delete_mapping(
            table,
            alloc.proto,
            alloc.external_port,
            alloc.internal_ip,
            dnat_port(alloc),
            public_ip,
        ),
        None => render_delete_element(table, alloc.proto, alloc.external_port),
    }
}

/// The error of a failed [`removal_script`]. A bidirectional removal names
/// the tunnel address in its SNAT and live elements, so only the reason
/// travels (see [`nft_reason`]).
fn removal_error(public_ip: Option<Ipv4Addr>, stderr: String) -> NatPmpError {
    NatPmpError::Backend(redacted(public_ip, stderr))
}

/// `stderr` as it may be logged: whole for a DNAT-only script, the reason
/// alone for a bidirectional one.
fn redacted(public_ip: Option<Ipv4Addr>, stderr: String) -> String {
    match public_ip {
        Some(_) => nft_reason(&stderr),
        None => stderr,
    }
}

/// Mirrors one allocator outcome into the kernel when mappings are
/// bidirectional.
///
/// The removals of every evicted mapping and the install of the granted one
/// go in ONE transaction. A refresh evicts and re-grants the same mapping,
/// and as two `nft` calls it would leave a gap in which the mapping guard
/// finds no live mapping and drops the flow's packets.
async fn apply_bidirectional<E: NftExecutor>(
    allocator: &Allocator,
    runner: &E,
    table: &str,
    public_ip: Ipv4Addr,
    outcome: crate::allocator::AllocateOutcome,
) -> Result<Allocation, NatPmpError> {
    let absent = |alloc: &Allocation| {
        render_absent_mapping(
            table,
            alloc.proto,
            alloc.external_port,
            alloc.internal_ip,
            dnat_port(alloc),
            public_ip,
        )
    };
    let mut script: String = outcome.evicted.iter().map(absent).collect();
    let mut result = outcome.result;

    // One socket has one public endpoint. A port-0 mapping forwards E to the
    // socket bound on E, so a later mapping naming that socket as its
    // internal port would need a second source for it: refuse it rather than
    // let the kernel abort the whole transaction on the duplicate key.
    if let Ok(alloc) = &result {
        let socket = (alloc.proto, alloc.internal_ip, dnat_port(alloc));
        let taken = allocator.snapshot_active().iter().any(|other| {
            other.external_port != alloc.external_port
                && (other.proto, other.internal_ip, dnat_port(other)) == socket
        });
        if taken {
            allocator.release(alloc);
            result = Err(NatPmpError::Backend(
                "the internal socket already holds a mapping on another external port".into(),
            ));
        }
    }

    if let Ok(alloc) = &result {
        script.push_str(&install_script(table, Some(public_ip), alloc));
    }
    if script.is_empty() {
        return result;
    }
    let Err(stderr) = runner.run_script(&script).await else {
        return result;
    };

    // The transaction rolled back whole. The evicted mappings have left the
    // allocator regardless, so their elements must leave the kernel on their
    // own, or a departed tenant's public port outlives its mapping.
    for evicted in &outcome.evicted {
        if runner.run_script(&absent(evicted)).await.is_err() {
            for step in mapping_deletes(
                table,
                evicted.proto,
                evicted.external_port,
                evicted.internal_ip,
                dnat_port(evicted),
                public_ip,
            ) {
                if let Err(error) = runner.run_script(&step).await {
                    tracing::warn!(
                        error = %nft_reason(&error),
                        "nft delete of an evicted mapping failed; an element may linger"
                    );
                }
            }
        }
    }
    let alloc = result?;
    // A timed-out nft process may have applied the transaction before its
    // result was lost: remove what it may have added before freeing the port.
    if runner.run_script(&absent(&alloc)).await.is_ok() {
        allocator.release(&alloc);
    } else {
        tracing::error!("uncertain nft add could not be cleaned up; port remains reserved");
    }
    Err(NatPmpError::Backend(nft_reason(&stderr)))
}

/// The first line of an `nft` failure: the reason. `nft` echoes the failing
/// statement on the following lines, and a mapping statement names a tunnel
/// address and the public port bound to it, which never go in a log.
fn nft_reason(stderr: &str) -> String {
    stderr.lines().next().unwrap_or_default().to_string()
}

/// Real `NftExecutor`: shell-out to `nft -f -` via `tokio::process`.
/// Linux-only (on macOS / other targets, tests use a mock and prod
/// code does not compile when `target_os != linux`).
#[cfg(target_os = "linux")]
pub struct ShellNftExecutor;

#[cfg(target_os = "linux")]
const NFT_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

#[cfg(target_os = "linux")]
impl ShellNftExecutor {
    /// Builds an executor; consumes no resources until the first
    /// `run_script` call.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

#[cfg(target_os = "linux")]
impl Default for ShellNftExecutor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "linux")]
impl NftExecutor for ShellNftExecutor {
    fn run_script(&self, script: &str) -> impl Future<Output = Result<(), String>> + Send {
        let script_owned = script.to_string();
        async move {
            let mut command = warrenguard_systool::SystemTool::Nft
                .tokio_command()
                .map_err(|e| format!("failed to spawn nft: {e}"))?;
            command.arg("-f").arg("-");
            run_nft_command(command, &script_owned, NFT_COMMAND_TIMEOUT).await
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_nft_command(
    mut command: tokio::process::Command,
    script: &str,
    timeout: Duration,
) -> Result<(), String> {
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    command
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("failed to spawn nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        tokio::time::timeout(timeout, stdin.write_all(script.as_bytes()))
            .await
            .map_err(|_| "nft command timed out while writing input".to_string())?
            .map_err(|e| format!("failed to write nft stdin: {e}"))?;
        drop(stdin);
    }
    let output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| "nft command timed out while waiting for exit".to_string())?
        .map_err(|e| format!("failed to wait for nft: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        Err(format!(
            "nft exited with {}: {}",
            output.status,
            stderr.trim()
        ))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod shell_nft_executor_tests {
    use super::*;

    #[tokio::test]
    async fn a_stalled_nft_process_is_bounded() {
        let mut command = warrenguard_systool::SystemTool::Sh
            .tokio_command()
            .expect("every Linux host has a shell");
        command.arg("-c").arg("cat >/dev/null; sleep 60");

        let result = run_nft_command(command, "test input", Duration::from_millis(50)).await;

        assert!(result.is_err_and(|e| e.contains("timed out")));
    }
}
