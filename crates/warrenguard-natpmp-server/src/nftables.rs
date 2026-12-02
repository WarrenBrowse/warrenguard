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
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::allocator::Allocator;
use crate::flows::{FlowEndQueue, FlowFilter};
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
/// the same host (hairpin). Nothing but the rules
/// [`render_bidirectional_setup`] installs ever sets it, and only while the
/// liveness gate is open, so a deployer's forward policy can let
/// tunnel-to-tunnel traffic through on this bit alone and drop every other
/// tunnel-to-tunnel flow.
pub const CT_MARK_HAIRPIN: u32 = 0x0400_0000;

/// Lowest source port a hairpin flow no mapping rewrote is given.
pub const HAIRPIN_SOURCE_PORT_MIN: u16 = 1024;
/// Highest source port a hairpin flow no mapping rewrote is given: below the
/// forwarded range, so the port owner never sees a source port equal to a
/// forwarded external port.
pub const HAIRPIN_SOURCE_PORT_MAX: u16 = warrenguard_config::NATPMP_EXTERNAL_PORT_MIN - 1;
const _: () = assert!(HAIRPIN_SOURCE_PORT_MIN < HAIRPIN_SOURCE_PORT_MAX);

/// How long the source rewrite and the hairpin stay open after the daemon's
/// last liveness refresh. The daemon refreshes well inside it, so only a dead
/// or wedged daemon lets it lapse.
pub const DEFAULT_LIVENESS_TIMEOUT: Duration = Duration::from_secs(45);

const SNAT_MAP_TCP: &str = "natpmp_tcp_snat";
const SNAT_MAP_UDP: &str = "natpmp_udp_snat";
const LIVE_SET_TCP: &str = "natpmp_tcp_live";
const LIVE_SET_UDP: &str = "natpmp_udp_live";
const REWRITE_SET_TCP: &str = "natpmp_tcp_rewrite";
const REWRITE_SET_UDP: &str = "natpmp_udp_rewrite";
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

fn rewrite_set_name(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => REWRITE_SET_TCP,
        Proto::Udp => REWRITE_SET_UDP,
    }
}

/// Configuration of bidirectional mappings (off unless the exit opts in).
///
/// RFC 6886 section 3.3: "All NAT gateways MUST ensure that mappings, however
/// created, are bidirectional." With it, a socket whose mapping its requester
/// consented to leaves from the mapping's public address and port for every
/// destination, instead of from a fresh random port per destination, and a
/// session of the same host can reach a forwarded port (hairpin), seeing the
/// caller's own mapping as source when the caller sends from such a socket
/// (RFC 4787 REQ-9a), and the public address with a port below the forwarded
/// range otherwise.
///
/// Consent is per mapping, read from the latest accepted Map request for it:
/// a UDP mapping with a non-zero internal port, requested from that very port
/// (the requester holds the socket). Every other mapping (TCP, which a UDP
/// request proves nothing about; internal port 0; a request sent from another
/// port) is forwarded inbound only and its socket keeps the deployer's
/// masquerade: a socket that did not ask must stay unlinkable across
/// destinations.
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
/// Per mapping, its elements always change together:
/// - `natpmp_<proto>_dnat` (the existing inbound map);
/// - `natpmp_<proto>_live`: the whole 4-tuple, which the marking and guard
///   chains compare against a flow's conntrack tuples;
/// - `natpmp_<proto>_snat`, for a mapping its requester consented to only
///   (see [`BidirectionalMapping`]): inner address and port to public
///   address and port, looked up on the source of a NEW flow at postrouting,
///   at a priority ahead of a `masquerade` at `srcnat`. Two nat chains on one
///   hook do not stack: the first to bind a translation wins, so a socket
///   this chain leaves alone still reaches the masquerade exactly as before.
///
/// A flow carrying the hairpin mark that no mapping rewrote leaves from
/// `public_ip` with a fully random port in
/// [`HAIRPIN_SOURCE_PORT_MIN`]..=[`HAIRPIN_SOURCE_PORT_MAX`]: the port owner
/// never sees a non-global source, nor a port it could take for a forwarded
/// one. That rule is not behind the liveness gate; the mark it matches is.
///
/// A flow a mapping translated is marked ([`CT_MARK_MAPPED_DNAT`],
/// [`CT_MARK_MAPPED_SNAT`]), and the forward guard drops any packet of a
/// marked flow whose mapping is no longer live, or, for a rewritten flow,
/// whose mapping no longer carries the rewrite (`natpmp_<proto>_rewrite`
/// holds consenting mappings only). Once the liveness gate lapses, rewritten
/// and hairpin flows are dropped too: a dead daemon cannot end them. The
/// backend also ends the kernel's existing translations on every change
/// ([`crate::flows`]); the guard is what holds while a deletion is pending or
/// races the change. Conntrack keeps a flow's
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
    let public_ip = mapping.public_ip;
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
    for proto in [Proto::Tcp, Proto::Udp] {
        out.push_str(&format!(
            "add set inet {table} {} {{ type ipv4_addr . inet_service . ipv4_addr . inet_service ; }}\n",
            rewrite_set_name(proto)
        ));
    }
    out.push_str(&format!(
        "add set inet {table} {ALIVE_SET} {{ type inet_proto ; flags timeout ; }}\n\
         add element inet {table} {ALIVE_SET} {{ tcp timeout {timeout}s, udp timeout {timeout}s }}\n\
         add chain inet {table} natpmp_snat\n\
         add chain inet {table} postrouting_natpmp {{ type nat hook postrouting priority srcnat - 10 ; policy accept ; }}\n\
         add rule inet {table} postrouting_natpmp meta l4proto @{ALIVE_SET} jump natpmp_snat\n\
         add rule inet {table} postrouting_natpmp oifname \"{tun}\" ct mark and {hairpin:#010x} == {hairpin:#010x} meta l4proto {{ tcp, udp }} snat ip to {public_ip}:{HAIRPIN_SOURCE_PORT_MIN}-{HAIRPIN_SOURCE_PORT_MAX} fully-random\n\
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
            "add rule inet {table} natpmp_mark_snat ct state new ct status snat meta l4proto {proto} ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst @natpmp_{proto}_rewrite ct mark set ct mark or {snat:#010x}\n"
        ));
    }
    out.push_str(&format!(
        "add chain inet {table} natpmp_mapping_guard {{ type filter hook forward priority filter - 5 ; policy accept ; }}\n"
    ));
    for proto in ["tcp", "udp"] {
        out.push_str(&format!(
            "add rule inet {table} natpmp_mapping_guard ct mark and {dnat:#010x} == {dnat:#010x} meta l4proto {proto} ct reply ip saddr . ct reply proto-src . ct original ip daddr . ct original proto-dst != @natpmp_{proto}_live drop\n\
             add rule inet {table} natpmp_mapping_guard ct mark and {snat:#010x} == {snat:#010x} meta l4proto {proto} ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst != @natpmp_{proto}_rewrite drop\n"
        ));
    }
    let gated = snat | hairpin;
    out.push_str(&format!(
        "add rule inet {table} natpmp_mapping_guard ct mark and {gated:#010x} != 0x00000000 meta l4proto != @{ALIVE_SET} drop\n"
    ));
    out
}

/// The element bodies of one mapping, in DNAT, SNAT, live, rewrite order.
fn mapping_elements(
    table: &str,
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    dnat_port: u16,
    public_ip: Ipv4Addr,
) -> [String; 4] {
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
        format!(
            "element inet {table} {} {{ {internal_ip} . {dnat_port} . {public_ip} . {external_port} }}",
            rewrite_set_name(proto)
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

/// The deletes of one bidirectional mapping, each on its own line, in DNAT,
/// SNAT, live, rewrite order.
fn mapping_deletes(
    table: &str,
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    dnat_port: u16,
    public_ip: Ipv4Addr,
) -> [String; 4] {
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
        format!(
            "delete element inet {table} {} {{ {internal_ip} . {dnat_port} . {public_ip} . {external_port} }}\n",
            rewrite_set_name(proto)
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

/// Adds one inbound-only mapping of a bidirectional backend: its DNAT and
/// live elements, no source rewrite. The live element lets the guard and the
/// hairpin mark recognise the mapping's flows like any other's.
#[must_use]
pub fn render_add_inbound_mapping(
    table: &str,
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    dnat_port: u16,
    public_ip: Ipv4Addr,
) -> String {
    let [dnat, _, live, _] = mapping_elements(
        table,
        proto,
        external_port,
        internal_ip,
        dnat_port,
        public_ip,
    );
    format!("add {dnat}\nadd {live}\n")
}

/// Removes one inbound-only mapping whether or not its elements are present,
/// the counterpart of [`render_absent_mapping`].
#[must_use]
pub fn render_absent_inbound_mapping(
    table: &str,
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    dnat_port: u16,
    public_ip: Ipv4Addr,
) -> String {
    let [dnat, _, live, _] = mapping_deletes(
        table,
        proto,
        external_port,
        internal_ip,
        dnat_port,
        public_ip,
    );
    format!(
        "{}{dnat}{live}",
        render_add_inbound_mapping(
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

    /// Ends the kernel flows `filter` names, so their next packet is
    /// evaluated by the current rules, and returns how many ended
    /// ([`crate::flows`]). [`ShellNftExecutor`] runs `conntrack -D`. The
    /// default ends none: an executor that cannot reach conntrack leaves
    /// each flow its old translation until the flow ends on its own.
    ///
    /// # Errors
    ///
    /// The reason, redacted: no address and no port.
    fn end_flows(&self, filter: &FlowFilter) -> impl Future<Output = Result<usize, String>> + Send {
        let _ = filter;
        async { Ok(0) }
    }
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
    /// With bidirectional mappings, every mapping whose elements the kernel
    /// may hold: recorded before the transaction that adds them, forgotten
    /// only once a transaction that removes them applied. Every allocation
    /// in the allocator is here, and an address named here stays claimed
    /// ([`Self::kernel_names_address`]) whether or not the allocator still
    /// holds its mapping.
    kernel: Arc<parking_lot::Mutex<Vec<KernelMapping>>>,
    /// The setup script, replayed to rebuild a table that vanished.
    setup: Arc<str>,
    /// The Port Fail guard's last requested set, replayed by a rebuild.
    guard_ips: Arc<parking_lot::Mutex<Vec<Ipv4Addr>>>,
    /// Whether each current grant consented, keyed by its slot and valid only
    /// for the exact allocation stored with it: what a rebuild gives the
    /// rewrite to, never a record that merely shares the key.
    consent: ConsentLedger,
    /// Flow deletions waiting for the budget, or retried after a failure.
    flows: FlowQueue,
}

type FlowQueue = Arc<parking_lot::Mutex<FlowEndQueue>>;

type ConsentLedger =
    Arc<parking_lot::Mutex<std::collections::HashMap<(Proto, u16), (Allocation, bool)>>>;

/// One mapping as the kernel may hold it with bidirectional mappings on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct KernelMapping {
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    dnat_port: u16,
    /// Whether it carries the source rewrite (its requester consented).
    rewrite: bool,
}

impl KernelMapping {
    fn of(alloc: &Allocation, rewrite: bool) -> Self {
        Self {
            proto: alloc.proto,
            external_port: alloc.external_port,
            internal_ip: alloc.internal_ip,
            dnat_port: dnat_port(alloc),
            rewrite,
        }
    }

    /// Whether these are the kernel elements of `alloc`.
    fn backs(&self, alloc: &Allocation) -> bool {
        (
            self.proto,
            self.external_port,
            self.internal_ip,
            self.dnat_port,
        ) == (
            alloc.proto,
            alloc.external_port,
            alloc.internal_ip,
            dnat_port(alloc),
        )
    }

    /// Whether the two would need one map key with two values: the same
    /// forwarded port, or the same rewritten socket.
    fn clashes_with(&self, other: &Self) -> bool {
        (self.proto, self.external_port) == (other.proto, other.external_port)
            || (self.rewrite
                && other.rewrite
                && (self.proto, self.internal_ip, self.dnat_port)
                    == (other.proto, other.internal_ip, other.dnat_port))
    }

    fn add_script(&self, table: &str, public_ip: Ipv4Addr) -> String {
        let render = if self.rewrite {
            render_add_mapping
        } else {
            render_add_inbound_mapping
        };
        render(
            table,
            self.proto,
            self.external_port,
            self.internal_ip,
            self.dnat_port,
            public_ip,
        )
    }

    fn absent_script(&self, table: &str, public_ip: Ipv4Addr) -> String {
        let render = if self.rewrite {
            render_absent_mapping
        } else {
            render_absent_inbound_mapping
        };
        render(
            table,
            self.proto,
            self.external_port,
            self.internal_ip,
            self.dnat_port,
            public_ip,
        )
    }
}

/// Whether a Map request consents to its mapping rewriting the source of the
/// mapped socket: a UDP mapping of a named socket, requested from that very
/// socket. A NAT-PMP request travels over UDP, so it proves nothing about a
/// TCP socket, and a port-0 mapping names no socket of the requester.
fn consents(proto: Proto, internal_port: u16, source_port: Option<u16>) -> bool {
    proto == Proto::Udp && internal_port != 0 && source_port == Some(internal_port)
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
    /// address. The Layer 3 [`HairpinSnat`] is not offered here: this backend
    /// rewrites the source of every hairpin itself (see
    /// [`render_bidirectional_setup`]).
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
        runner.run_script(&setup).await.map_err(|e| nft_error(&e))?;
        // Conntrack outlives the process. A flow a previous daemon rewrote,
        // forwarded through a mapping or hairpinned keeps that translation,
        // whether or not this one runs the same option or the same mappings.
        let flows: FlowQueue = Arc::new(parking_lot::Mutex::new(FlowEndQueue::new(Instant::now())));
        end_flows(
            runner.as_ref(),
            &flows,
            vec![
                FlowFilter::Marked(CT_MARK_MAPPED_SNAT),
                FlowFilter::Marked(CT_MARK_MAPPED_DNAT),
                FlowFilter::Marked(CT_MARK_HAIRPIN),
            ],
            0,
        )
        .await;
        Ok(Self {
            allocator: Arc::new(Allocator::new()),
            runner,
            operations: Arc::new(tokio::sync::Mutex::new(())),
            table: table.to_string(),
            chain: chain.to_string(),
            portfail_guard,
            bidirectional,
            kernel: Arc::new(parking_lot::Mutex::new(Vec::new())),
            setup: setup.into(),
            guard_ips: Arc::new(parking_lot::Mutex::new(Vec::new())),
            consent: Arc::default(),
            flows,
        })
    }

    fn bidi(&self) -> Option<Bidi<E>> {
        let mapping = self.bidirectional.as_ref()?;
        Some(Bidi {
            allocator: Arc::clone(&self.allocator),
            runner: Arc::clone(&self.runner),
            kernel: Arc::clone(&self.kernel),
            table: self.table.clone(),
            public_ip: mapping.public_ip,
            setup: Arc::clone(&self.setup),
            guard_set: self.portfail_guard.as_ref().map(|g| g.set.clone()),
            guard_ips: Arc::clone(&self.guard_ips),
            consent: Arc::clone(&self.consent),
            flows: Arc::clone(&self.flows),
        })
    }

    /// The bidirectional configuration this backend was built with, `None`
    /// when its mappings are inbound only. A deployer keys the upkeep the
    /// feature needs ([`Self::refresh_liveness`], [`Self::sweep_expired`]) on
    /// it.
    #[must_use]
    pub fn bidirectional(&self) -> Option<&BidirectionalMapping> {
        self.bidirectional.as_ref()
    }

    /// Whether the kernel may still hold elements of a mapping to `addr`
    /// with bidirectional mappings on, including a mapping the allocator no
    /// longer holds whose removal has not applied yet. A deployer reusing
    /// tunnel addresses keeps such an address for its departed client until
    /// this turns false: a rewrite element left behind would hand the next
    /// tenant the departed one's public port. Always false without the
    /// feature.
    #[must_use]
    ///
    /// It is also true, in both modes, while a deletion of the address's
    /// kernel flows waits ([`crate::flows`]): a translation that outlived its
    /// mapping must not reach the address's next tenant.
    pub fn kernel_names_address(&self, addr: Ipv4Addr) -> bool {
        self.kernel.lock().iter().any(|m| m.internal_ip == addr)
            || self.flows.lock().names_address(addr)
    }

    /// Removes from the kernel every mapping that has expired, and retries
    /// every earlier removal that failed, without waiting for a request to
    /// sweep them lazily. With bidirectional mappings, a deployer calls it on
    /// a timer so an expired mapping's elements leave the kernel within a
    /// bounded delay. A table that vanished under the backend (an `nft`
    /// reload flushed the ruleset) is rebuilt first. The operation lock is
    /// held for at most three `nft` calls at a time (probe, rebuild, one
    /// batch removal), then for one call per mapping retried on its own, so
    /// NAT-PMP requests are served in between. Every kernel flow whose
    /// translation a removed mapping carried is then ended ([`crate::flows`]),
    /// and the flow deletions that wait run. Without the feature only those
    /// waiting deletions run, and expiry stays lazy, on the next request.
    ///
    /// # Errors
    ///
    /// Returns [`NatPmpError::Backend`] when a removal failed; that mapping
    /// stays recorded, its address stays named by
    /// [`Self::kernel_names_address`], and the next sweep retries it.
    pub fn sweep_expired(&self) -> impl Future<Output = Result<(), NatPmpError>> + Send {
        self.sweep_expired_at(Instant::now())
    }

    /// [`Self::sweep_expired`] with an injectable `now`.
    ///
    /// # Errors
    ///
    /// See [`Self::sweep_expired`].
    pub fn sweep_expired_at(
        &self,
        now: Instant,
    ) -> impl Future<Output = Result<(), NatPmpError>> + Send {
        let operations = Arc::clone(&self.operations);
        let bidi = self.bidi();
        let runner = Arc::clone(&self.runner);
        let flows = Arc::clone(&self.flows);
        async move {
            let Some(bidi) = bidi else {
                // Without the feature the sweep only runs the deletions that
                // wait; expiry stays lazy, on the next request.
                end_flows(runner.as_ref(), &flows, Vec::new(), usize::MAX).await;
                return Ok(());
            };
            let before = bidi.records();
            let swept = bidi.sweep(&operations, now).await;
            bidi.end_transition(&before, usize::MAX).await;
            swept
        }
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
            .map_err(|e| nft_error(&e))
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
        ips.clone_into(&mut self.guard_ips.lock());
        let script = render_sync_client_ips(&self.table, &guard.set, ips);
        self.runner
            .run_script(&script)
            .await
            .map_err(|e| nft_error(&e))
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
    ///
    /// No requester is named, so with bidirectional mappings the mapping is
    /// inbound only (see [`Self::allocate_from_at`]).
    pub fn allocate_at(
        &self,
        client_ip: Ipv4Addr,
        proto: Proto,
        internal_port: u16,
        suggested_external_port: u16,
        lifetime: Duration,
        now: Instant,
    ) -> impl Future<Output = Result<Allocation, NatPmpError>> + Send {
        self.allocate_for(
            client_ip,
            None,
            proto,
            internal_port,
            suggested_external_port,
            lifetime,
            now,
        )
    }

    /// [`PortForwardingBackend::allocate_from`] with an injectable `now`.
    /// With bidirectional mappings, the mapping rewrites its socket's source
    /// only when `requester` consents (see [`BidirectionalMapping`]); a
    /// renewal decides again, upgrading or downgrading the mapping in one
    /// transaction.
    ///
    /// # Errors
    ///
    /// See [`Self::allocate_at`].
    pub fn allocate_from_at(
        &self,
        requester: SocketAddrV4,
        proto: Proto,
        internal_port: u16,
        suggested_external_port: u16,
        lifetime: Duration,
        now: Instant,
    ) -> impl Future<Output = Result<Allocation, NatPmpError>> + Send {
        self.allocate_for(
            *requester.ip(),
            Some(requester.port()),
            proto,
            internal_port,
            suggested_external_port,
            lifetime,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)] // the trait's request plus the requester and the clock
    fn allocate_for(
        &self,
        client_ip: Ipv4Addr,
        source_port: Option<u16>,
        proto: Proto,
        internal_port: u16,
        suggested_external_port: u16,
        lifetime: Duration,
        now: Instant,
    ) -> impl Future<Output = Result<Allocation, NatPmpError>> + Send {
        let allocator = Arc::clone(&self.allocator);
        let runner = Arc::clone(&self.runner);
        let operations = Arc::clone(&self.operations);
        let bidi = self.bidi();
        let flows = Arc::clone(&self.flows);
        let table = self.table.clone();
        let rewrite = consents(proto, internal_port, source_port);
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

            if let Some(bidi) = bidi {
                return bidi.apply(outcome, rewrite).await;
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
                        error = %nft_reason(&stderr),
                        "nft delete element for evicted mapping failed; DNAT rule may linger"
                    );
                }
            }
            // A forward that left (expired, or moved to another port) stops
            // delivering at once, rather than while its peer keeps sending.
            let kept = outcome.result.as_ref().ok().map(dnat_target);
            let ends = outcome
                .evicted
                .iter()
                .filter(|e| kept != Some(dnat_target(e)))
                .map(forwarded_flows)
                .collect();
            end_flows(runner.as_ref(), &flows, ends, DRAIN_PER_OPERATION).await;

            // Evicted entries are now torn down on every path. Surface
            // the allocation result; on failure we return here, having
            // already cleaned up the kernel state above.
            let alloc = outcome.result?;

            // 3. Inject the nftables rule for the new allocation. If
            // injection fails, roll back the Allocator to avoid leaking
            // a phantom mapping that nothing routes to.
            let script = render_add_element(
                &table,
                alloc.proto,
                alloc.external_port,
                alloc.internal_ip,
                dnat_port(&alloc),
            );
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
                return Err(nft_error(&stderr));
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

    fn allocate_from(
        &self,
        requester: SocketAddrV4,
        proto: Proto,
        internal_port: u16,
        suggested_external_port: u16,
        lifetime: Duration,
    ) -> impl Future<Output = Result<Allocation, NatPmpError>> + Send {
        self.allocate_from_at(
            requester,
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
        let bidi = self.bidi();
        let flows = Arc::clone(&self.flows);
        let table = self.table.clone();
        let alloc = alloc.clone();
        async move {
            let _operation = operations.lock().await;
            if let Some(bidi) = bidi {
                return bidi.release(&alloc).await;
            }
            // Keep the port reserved until the kernel rule is gone. Releasing
            // RAM after a failed delete could hand a still-forwarded port to
            // another client.
            let script = render_delete_element(&table, alloc.proto, alloc.external_port);
            runner
                .run_script(&script)
                .await
                .map_err(|e| nft_error(&e))?;
            allocator.release(&alloc);
            end_flows(
                runner.as_ref(),
                &flows,
                vec![forwarded_flows(&alloc)],
                DRAIN_PER_OPERATION,
            )
            .await;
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
        let bidi = self.bidi();
        let flows = Arc::clone(&self.flows);
        let table = self.table.clone();
        async move {
            let _operation = operations.lock().await;
            let Some(alloc) = allocator.snapshot_active().into_iter().find(|alloc| {
                alloc.internal_ip == client_ip
                    && alloc.internal_port == internal_port
                    && alloc.proto == proto
            }) else {
                return Ok(false);
            };
            if let Some(bidi) = bidi {
                bidi.release(&alloc).await?;
                return Ok(true);
            }
            let script = render_delete_element(&table, alloc.proto, alloc.external_port);
            runner
                .run_script(&script)
                .await
                .map_err(|e| nft_error(&e))?;
            allocator.release(&alloc);
            end_flows(
                runner.as_ref(),
                &flows,
                vec![forwarded_flows(&alloc)],
                DRAIN_PER_OPERATION,
            )
            .await;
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
        let bidi = self.bidi();
        let table = self.table.clone();
        async move {
            let _operation = operations.lock().await;
            let mut live = Vec::new();
            for alloc in allocator.restore(entries) {
                // The consent of the request that made a mapping is not
                // saved: a restored mapping is inbound only until its next
                // renewal from the mapped socket.
                let installed = match bidi.as_ref() {
                    Some(bidi) => {
                        bidi.note_consent(&alloc, false);
                        let installed = bidi
                            .install(&[], Some(KernelMapping::of(&alloc, false)))
                            .await;
                        if installed.is_err() {
                            bidi.forget_consent(&alloc);
                        }
                        installed
                    }
                    None => runner
                        .run_script(&render_add_element(
                            &table,
                            alloc.proto,
                            alloc.external_port,
                            alloc.internal_ip,
                            dnat_port(&alloc),
                        ))
                        .await
                        .map_err(|e| nft_reason(&e)),
                };
                if let Err(reason) = installed {
                    // Drop only this slot, WITHOUT arming a cooldown:
                    // nothing routes to it, so the owner's fresh
                    // re-request must be able to grab it back at once,
                    // and the pair's other leg (restored separately)
                    // must not be collaterally evicted.
                    allocator.take_active_for_slot(alloc.external_port, alloc.proto);
                    tracing::warn!(
                        error = %reason,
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

/// How many recorded mappings may wait for a removal that has not applied
/// (their mapping has left the allocator) before a new grant is refused.
/// Each one keeps its address claimed, so a kernel that stops applying
/// anything must not let requests pin addresses without bound.
pub const MAX_UNCONFIRMED_REMOVALS: usize = 256;

/// How many mappings one sweep removes one by one after its single batch
/// removal failed. Each takes the operation lock for one `nft` call only.
const MAX_SWEEP_RETRIES: usize = 16;

/// Everything the bidirectional paths need, cloned out of the backend so a
/// `'static` future can own it.
struct Bidi<E> {
    allocator: Arc<Allocator>,
    runner: Arc<E>,
    kernel: Arc<parking_lot::Mutex<Vec<KernelMapping>>>,
    table: String,
    public_ip: Ipv4Addr,
    setup: Arc<str>,
    guard_set: Option<String>,
    guard_ips: Arc<parking_lot::Mutex<Vec<Ipv4Addr>>>,
    consent: ConsentLedger,
    flows: FlowQueue,
}

impl<E: NftExecutor> Bidi<E> {
    fn records(&self) -> Vec<KernelMapping> {
        self.kernel.lock().clone()
    }

    /// Ends the kernel flows whose translation changed between `before` and
    /// the records now (see [`transition_ends`]), after the `nft` change.
    async fn end_transition(&self, before: &[KernelMapping], drain: usize) {
        let after = self.records();
        let filters = transition_ends(before, &after, self.public_ip);
        end_flows(self.runner.as_ref(), &self.flows, filters, drain).await;
    }

    /// The bidirectional body of `sweep_expired_at`: the lock is held for at
    /// most three `nft` calls at a time, then for one call per mapping
    /// retried on its own.
    async fn sweep(
        &self,
        operations: &tokio::sync::Mutex<()>,
        now: Instant,
    ) -> Result<(), NatPmpError> {
        let bidi = self;
        let unconfirmed = {
            let _operation = operations.lock().await;
            bidi.allocator.sweep_expired_at(now);
            let active = bidi.allocator.snapshot_active();
            bidi.consent
                .lock()
                .retain(|_, (grant, _)| active.contains(grant));
            if bidi.table_missing().await {
                bidi.rebuild().await.map_err(NatPmpError::Backend)?;
            }
            let unconfirmed = bidi.unconfirmed();
            if unconfirmed.is_empty() {
                return Ok(());
            }
            let script: String = unconfirmed
                .iter()
                .map(|m| m.absent_script(&bidi.table, bidi.public_ip))
                .collect();
            if bidi.runner.run_script(&script).await.is_ok() {
                bidi.kernel.lock().retain(|m| !unconfirmed.contains(m));
                return Ok(());
            }
            unconfirmed
        };
        // One by one, each under the lock for a single `nft` call, so
        // NAT-PMP requests go through between them.
        let mut left = unconfirmed.len().saturating_sub(MAX_SWEEP_RETRIES);
        for m in unconfirmed.iter().take(MAX_SWEEP_RETRIES) {
            let _operation = operations.lock().await;
            if bidi.unconfirmed().contains(m) && !bidi.remove_one(m).await {
                left += 1;
            }
        }
        if left == 0 {
            Ok(())
        } else {
            Err(NatPmpError::Backend(
                "some expired mappings could not be removed; the next sweep retries them".into(),
            ))
        }
    }

    /// [`Self::apply_rules`], then the end of every kernel flow whose
    /// translation it changed.
    async fn apply(
        &self,
        outcome: crate::allocator::AllocateOutcome,
        rewrite: bool,
    ) -> Result<Allocation, NatPmpError> {
        let before = self.records();
        let result = self.apply_rules(outcome, rewrite).await;
        self.end_transition(&before, DRAIN_PER_OPERATION).await;
        result
    }

    /// [`Self::release_rules`], then the end of the released mapping's flows.
    async fn release(&self, alloc: &Allocation) -> Result<(), NatPmpError> {
        let before = self.records();
        let result = self.release_rules(alloc).await;
        self.end_transition(&before, DRAIN_PER_OPERATION).await;
        result
    }
    fn note_consent(&self, alloc: &Allocation, rewrite: bool) {
        self.consent
            .lock()
            .insert((alloc.proto, alloc.external_port), (alloc.clone(), rewrite));
    }

    fn forget_consent(&self, alloc: &Allocation) {
        let mut ledger = self.consent.lock();
        if ledger
            .get(&(alloc.proto, alloc.external_port))
            .is_some_and(|(held, _)| held == alloc)
        {
            ledger.remove(&(alloc.proto, alloc.external_port));
        }
    }

    /// Releases `alloc` from the allocator and forgets its consent.
    fn release_grant(&self, alloc: &Allocation) {
        self.allocator.release(alloc);
        self.forget_consent(alloc);
    }

    /// The recorded mappings no allocation backs: removals not yet applied.
    fn unconfirmed(&self) -> Vec<KernelMapping> {
        let active = self.allocator.snapshot_active();
        let mut out: Vec<KernelMapping> = Vec::new();
        for m in self.kernel.lock().iter() {
            if !active.iter().any(|a| m.backs(a)) && !out.contains(m) {
                out.push(*m);
            }
        }
        out
    }

    /// Mirrors one allocator outcome into the kernel. A grant that the
    /// kernel did not confirm is taken back out of the allocator: nothing
    /// holds quota without its kernel elements, and whatever the kernel may
    /// still hold of it stays recorded, its address claimed, until a removal
    /// applies.
    async fn apply_rules(
        &self,
        outcome: crate::allocator::AllocateOutcome,
        rewrite: bool,
    ) -> Result<Allocation, NatPmpError> {
        if let Ok(alloc) = &outcome.result
            && self.unconfirmed().len() >= MAX_UNCONFIRMED_REMOVALS
        {
            // Refused before anything is recorded, and released before any
            // install: a rebuild on the way must not find it in the
            // allocator. The evicted mappings still leave the kernel.
            self.release_grant(alloc);
            let _ = self.install(&outcome.evicted, None).await;
            return Err(NatPmpError::Backend(
                "too many removals have not applied; refusing new mappings until a sweep clears them"
                    .into(),
            ));
        }
        let granted = outcome.result.as_ref().ok().map(|alloc| {
            self.note_consent(alloc, rewrite);
            KernelMapping::of(alloc, rewrite)
        });
        match self.install(&outcome.evicted, granted).await {
            Ok(()) => outcome.result,
            Err(reason) => {
                let alloc = outcome.result?;
                self.release_grant(&alloc);
                Err(NatPmpError::Backend(reason))
            }
        }
    }

    /// Removes from the kernel every recorded mapping `evicted` names or
    /// `granted` clashes with, and installs `granted`, in ONE transaction. A
    /// refresh evicts and re-grants the same mapping, and as two `nft` calls
    /// it would leave a gap in which the mapping guard finds no live mapping
    /// and drops the flow's packets. A mapping out of the allocator whose
    /// elements are still in the kernel (an operator revoke the cleanup
    /// worker has not torn down yet, a removal that failed) is removed here
    /// when the new one needs its key, instead of making the install fail.
    ///
    /// On failure, a table that is gone (an `nft` reload flushed it) is
    /// rebuilt from the allocator, `granted` included; otherwise every
    /// mapping involved is removed on its own, and those whose removal fails
    /// stay recorded. Returns the redacted reason.
    async fn install(
        &self,
        evicted: &[Allocation],
        granted: Option<KernelMapping>,
    ) -> Result<(), String> {
        let (replaced, script) = {
            let mut held = self.kernel.lock();
            let mut replaced: Vec<KernelMapping> = Vec::new();
            for m in held.iter() {
                let goes = evicted.iter().any(|e| m.backs(e))
                    || granted.is_some_and(|g| g.clashes_with(m));
                if goes && !replaced.contains(m) {
                    replaced.push(*m);
                }
            }
            let mut script: String = replaced
                .iter()
                .map(|m| m.absent_script(&self.table, self.public_ip))
                .collect();
            if let Some(g) = granted {
                script.push_str(&g.add_script(&self.table, self.public_ip));
                // Recorded before the transaction runs: a lost result may
                // still have applied it.
                if !held.contains(&g) {
                    held.push(g);
                }
            }
            (replaced, script)
        };
        if script.is_empty() {
            return Ok(());
        }
        let Err(stderr) = self.runner.run_script(&script).await else {
            let mut held = self.kernel.lock();
            held.retain(|m| !replaced.contains(m));
            if let Some(g) = granted
                && !held.contains(&g)
            {
                held.push(g);
            }
            return Ok(());
        };
        if self.table_missing().await && self.rebuild().await.is_ok() {
            return Ok(());
        }
        let mut pending = replaced;
        if let Some(g) = granted
            && !pending.contains(&g)
        {
            pending.push(g);
        }
        for m in &pending {
            self.remove_one(m).await;
        }
        Err(nft_reason(&stderr))
    }

    /// Removes `alloc`'s elements and, when the allocator still holds exactly
    /// `alloc`, the allocation. A copy of a mapping the allocator no longer
    /// holds (the cleanup worker's release of a revoked one) removes only the
    /// elements that back no current allocation, and never releases the
    /// slot's current holder.
    async fn release_rules(&self, alloc: &Allocation) -> Result<(), NatPmpError> {
        let current = self
            .allocator
            .snapshot_active()
            .into_iter()
            .find(|a| (a.external_port, a.proto) == (alloc.external_port, alloc.proto));
        let is_current = current.as_ref() == Some(alloc);
        let mut targets: Vec<KernelMapping> = Vec::new();
        for m in self.kernel.lock().iter() {
            let spare = !is_current && current.as_ref().is_some_and(|c| m.backs(c));
            if m.backs(alloc) && !spare && !targets.contains(m) {
                targets.push(*m);
            }
        }
        if !targets.is_empty() {
            let script: String = targets
                .iter()
                .map(|m| m.absent_script(&self.table, self.public_ip))
                .collect();
            if let Err(stderr) = self.runner.run_script(&script).await {
                if !self.table_missing().await {
                    // The allocation stays reserved and its elements stay
                    // recorded: a still-forwarded port must not go to
                    // another client.
                    return Err(nft_error(&stderr));
                }
                // The flush took the elements with it. The release goes
                // through BEFORE the rebuild, which must not reinstall a
                // mapping its client deleted or never received.
                self.kernel.lock().retain(|m| !targets.contains(m));
                if is_current {
                    self.release_grant(alloc);
                }
                let _ = self.rebuild().await;
                return Ok(());
            }
            self.kernel.lock().retain(|m| !targets.contains(m));
        }
        if is_current {
            self.release_grant(alloc);
        }
        Ok(())
    }

    /// Removes one mapping in its own transaction, forgetting it if the
    /// removal applied. Returns whether it did.
    async fn remove_one(&self, m: &KernelMapping) -> bool {
        match self
            .runner
            .run_script(&m.absent_script(&self.table, self.public_ip))
            .await
        {
            Ok(()) => {
                self.kernel.lock().retain(|k| k != m);
                true
            }
            Err(stderr) => {
                tracing::warn!(
                    error = %nft_reason(&stderr),
                    "nft removal of a mapping failed; its address stays claimed until a sweep removes it"
                );
                false
            }
        }
    }

    /// Whether the daemon's table is gone, as after an `nft` reload that
    /// flushed the ruleset. Only that answer counts: a probe that failed for
    /// another reason (a wedged `nft`) says nothing about the table.
    async fn table_missing(&self) -> bool {
        match self
            .runner
            .run_script(&format!("list table inet {}\n", self.table))
            .await
        {
            Ok(()) => false,
            Err(stderr) => stderr.contains("No such file or directory"),
        }
    }

    /// Recreates the table from the allocator in ONE transaction: the setup
    /// script (which resets the table), every allocation's elements, with the
    /// rewrite only for the allocator's current grant whose request consented
    /// (never from a record that merely shares its key), and the Port Fail
    /// guard's last set. The flush took every element with it, so afterwards
    /// the records are exactly the allocations and no address stays claimed
    /// for a removal.
    async fn rebuild(&self) -> Result<(), String> {
        let active = self.allocator.snapshot_active();
        let mappings: Vec<KernelMapping> = {
            let ledger = self.consent.lock();
            active
                .iter()
                .map(|a| {
                    let rewrite = ledger
                        .get(&(a.proto, a.external_port))
                        .is_some_and(|(grant, consented)| grant == a && *consented);
                    KernelMapping::of(a, rewrite)
                })
                .collect()
        };
        let mut script = self.setup.to_string();
        for m in &mappings {
            script.push_str(&m.add_script(&self.table, self.public_ip));
        }
        if let Some(set) = self.guard_set.as_deref() {
            for ip in self.guard_ips.lock().iter() {
                script.push_str(&format!(
                    "add element inet {} {set} {{ {ip} }}\n",
                    self.table
                ));
            }
        }
        match self.runner.run_script(&script).await {
            Ok(()) => {
                *self.kernel.lock() = mappings;
                tracing::warn!("the NAT-PMP table was missing; rebuilt from the recorded mappings");
                Ok(())
            }
            Err(stderr) => {
                let reason = nft_reason(&stderr);
                tracing::warn!(error = %reason, "rebuilding the missing NAT-PMP table failed");
                Err(reason)
            }
        }
    }
}

/// How many waiting deletions a mapping operation runs after its own.
const DRAIN_PER_OPERATION: usize = 2;

/// Where a DNAT-only forward sends its traffic: what a re-grant must keep
/// for its flows to stay valid.
fn dnat_target(alloc: &Allocation) -> (Proto, u16, Ipv4Addr, u16) {
    (
        alloc.proto,
        alloc.external_port,
        alloc.internal_ip,
        dnat_port(alloc),
    )
}

/// The flows a DNAT-only forward delivered to its socket.
fn forwarded_flows(alloc: &Allocation) -> FlowFilter {
    FlowFilter::To {
        proto: alloc.proto,
        addr: alloc.internal_ip,
        port: Some(dnat_port(alloc)),
        public: None,
        ext: Some(alloc.external_port),
    }
}

/// The kernel flows to end when the recorded mappings go from `before` to
/// `after`.
///
/// For a mapping that left: the flows forwarded through its port, unless a
/// mapping of the same port to the same socket replaced it; and, when it
/// carried the rewrite, the flows the rewrite translated, unless its
/// replacement carries the same rewrite. For a mapping that arrived with the
/// rewrite: every flow of its socket, so a flow opened before (masqueraded,
/// or on a previous port) takes the mapping at its next packet. A renewal
/// that changes nothing ends nothing.
fn transition_ends(
    before: &[KernelMapping],
    after: &[KernelMapping],
    public: Ipv4Addr,
) -> Vec<FlowFilter> {
    let mut out = Vec::new();
    let added: Vec<&KernelMapping> = after.iter().filter(|m| !before.contains(m)).collect();
    let mut removed: Vec<&KernelMapping> = Vec::new();
    for m in before.iter().filter(|m| !after.contains(m)) {
        if !removed.contains(&m) {
            removed.push(m);
        }
    }
    for r in removed {
        let successor = added.iter().find(|g| {
            (g.proto, g.internal_ip, g.dnat_port, g.external_port)
                == (r.proto, r.internal_ip, r.dnat_port, r.external_port)
        });
        if successor.is_none() {
            out.push(FlowFilter::To {
                proto: r.proto,
                addr: r.internal_ip,
                port: Some(r.dnat_port),
                public: Some(public),
                ext: Some(r.external_port),
            });
        }
        if r.rewrite && !successor.is_some_and(|g| g.rewrite) {
            out.push(FlowFilter::From {
                proto: r.proto,
                addr: r.internal_ip,
                port: Some(r.dnat_port),
                via: Some(SocketAddrV4::new(public, r.external_port)),
            });
        }
    }
    for g in added.into_iter().filter(|g| g.rewrite) {
        out.push(FlowFilter::From {
            proto: g.proto,
            addr: g.internal_ip,
            port: Some(g.dnat_port),
            via: None,
        });
    }
    crate::flows::coalesce(&out)
}

/// Runs up to `drain` deletions that were already waiting, then `filters`
/// under the deletion budget: each that gets a token runs now, the others
/// wait, and one that fails waits too, logged without any address or port,
/// for the next operation or sweep rather than a retry on the spot.
async fn end_flows<E: NftExecutor>(
    runner: &E,
    queue: &parking_lot::Mutex<FlowEndQueue>,
    filters: Vec<FlowFilter>,
    drain: usize,
) {
    for _ in 0..drain {
        let Some(filter) = queue.lock().next_ready(Instant::now()) else {
            break;
        };
        end_one(runner, queue, filter).await;
    }
    for filter in filters {
        let go = queue.lock().take_token(Instant::now());
        if go {
            end_one(runner, queue, filter).await;
        } else {
            queue.lock().defer(filter);
        }
    }
}

async fn end_one<E: NftExecutor>(
    runner: &E,
    queue: &parking_lot::Mutex<FlowEndQueue>,
    filter: FlowFilter,
) {
    if let Err(reason) = runner.end_flows(&filter).await {
        tracing::warn!(
            error = %reason,
            "ending a changed mapping's kernel flows failed; retried later"
        );
        queue.lock().defer(filter);
    }
}

/// What of an `nft` failure may travel in an error or a log, in every mode:
/// the first line, the reason, with every number masked. `nft` echoes the
/// failing statement on the following lines, and a statement names tunnel
/// addresses and the ports bound to them; the first line carries the
/// statement's position, and for some errors a token of it.
fn nft_reason(stderr: &str) -> String {
    let first = stderr.lines().next().unwrap_or_default();
    let mut out = String::with_capacity(first.len());
    let mut in_number = false;
    for c in first.chars() {
        if c.is_ascii_digit() {
            if !in_number {
                out.push('N');
            }
            in_number = true;
        } else {
            in_number = false;
            out.push(c);
        }
    }
    out
}

/// [`nft_reason`] for the other tools the backend runs.
pub(crate) fn redact(stderr: &str) -> String {
    nft_reason(stderr)
}

/// The error of a failed `nft` script, redacted (see [`nft_reason`]).
fn nft_error(stderr: &str) -> NatPmpError {
    NatPmpError::Backend(nft_reason(stderr))
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    #[test]
    fn an_nft_failure_keeps_its_reason_and_loses_every_address_and_port() {
        let stderr = "nft exited with exit status: 1: /dev/stdin:2:1-58: Error: Could not process rule: File exists\n\
                      add element inet warren natpmp_udp_snat { 10.66.0.42 . 40001 : 203.0.113.1 . 60001 }\n\
                      ^^^^^^^^^^^^^^^^^^^^^^^^";
        let reason = nft_reason(stderr);
        assert_eq!(
            reason,
            "nft exited with exit status: N: /dev/stdin:N:N-N: Error: Could not process rule: File exists"
        );
        let token = nft_reason("Error: syntax error, unexpected 10.66.0.42 near 60001");
        assert!(
            !token.contains("10.66") && !token.contains("60001"),
            "{token}"
        );
    }

    #[test]
    fn consent_needs_udp_a_named_socket_and_a_request_from_it() {
        assert!(consents(Proto::Udp, 40_001, Some(40_001)));
        assert!(!consents(Proto::Tcp, 40_001, Some(40_001)));
        assert!(!consents(Proto::Udp, 0, Some(0)));
        assert!(!consents(Proto::Udp, 40_001, Some(5_351)));
        assert!(!consents(Proto::Udp, 40_001, None));
    }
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

    fn end_flows(&self, filter: &FlowFilter) -> impl Future<Output = Result<usize, String>> + Send {
        let args = crate::flows::conntrack_args(filter);
        async move {
            let mut command = warrenguard_systool::SystemTool::Conntrack
                .tokio_command()
                .map_err(|e| format!("failed to spawn conntrack: {e}"))?;
            command.args(&args);
            run_conntrack_command(command, crate::flows::CONNTRACK_COMMAND_TIMEOUT).await
        }
    }
}

/// Runs a `conntrack -D` and reads its outcome. Its stdout, the deleted
/// entries with their addresses and ports, is never read.
#[cfg(target_os = "linux")]
async fn run_conntrack_command(
    mut command: tokio::process::Command,
    timeout: Duration,
) -> Result<usize, String> {
    use std::process::Stdio;

    command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let child = command
        .spawn()
        .map_err(|e| format!("failed to spawn conntrack: {e}"))?;
    let output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| "conntrack timed out".to_string())?
        .map_err(|e| format!("failed to wait for conntrack: {e}"))?;
    crate::flows::conntrack_outcome(&String::from_utf8_lossy(&output.stderr))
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
    async fn a_stalled_conntrack_process_is_bounded_and_counted_as_failed() {
        let mut command = warrenguard_systool::SystemTool::Sh
            .tokio_command()
            .expect("every Linux host has a shell");
        command.arg("-c").arg("sleep 60");

        let result = run_conntrack_command(command, Duration::from_millis(50)).await;

        assert_eq!(result, Err("conntrack timed out".to_string()));
    }

    #[tokio::test]
    async fn conntrack_s_answer_is_read_from_its_stderr_and_its_stdout_never() {
        let mut command = warrenguard_systool::SystemTool::Sh
            .tokio_command()
            .expect("every Linux host has a shell");
        command.arg("-c").arg(
            "echo 'udp 17 29 src=10.66.0.42 sport=40001'; \
             echo 'conntrack v1.4.8 (conntrack-tools): 1 flow entries have been deleted.' >&2; exit 0",
        );
        assert_eq!(
            run_conntrack_command(command, Duration::from_secs(5)).await,
            Ok(1)
        );
    }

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
