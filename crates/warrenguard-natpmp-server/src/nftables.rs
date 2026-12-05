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

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use crate::allocator::Allocator;
use crate::flows::{FlowEndQueue, FlowFilter, Lane};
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
/// Conntrack mark bit on a departed holder's flow, kept rather than deleted
/// so that its entry keeps holding its public port toward its remote
/// ([`crate::flows`]). Set only by the flow worker's `conntrack -U`, with a
/// mask, and never cleared: the dead-flow guard ([`render_dead_flow_guard`])
/// drops every packet of such a flow.
pub const CT_MARK_DEAD: u32 = 0x0800_0000;

/// The flow worker's own table, holding the dead-flow guard. A table of its
/// own because the worker also runs without the NAT-PMP backend (a deployer
/// that only cleans released tunnel addresses), and because the backend's
/// table is replaced by its rebuild.
pub const DEAD_FLOW_TABLE: &str = "warren_dead_flows";

/// How often the flow worker installs the dead-flow guard again while it
/// runs: a ruleset reload that flushed every table leaves the dead flows
/// unguarded for at most this long.
pub const DEAD_FLOW_GUARD_REASSERT: Duration = Duration::from_secs(30);

/// Renders the dead-flow guard: a forward chain of [`DEAD_FLOW_TABLE`] that
/// drops every packet of a flow carrying [`CT_MARK_DEAD`], in both families.
/// Every packet of a dead flow crosses the forward hook, since its translated
/// end is a tunnel address. Idempotent: the chain is flushed and its one rule
/// written again, so installing it again repairs it whatever was left.
#[must_use]
pub fn render_dead_flow_guard() -> String {
    let dead = CT_MARK_DEAD;
    format!(
        "add table inet {DEAD_FLOW_TABLE}\n\
         add chain inet {DEAD_FLOW_TABLE} forward {{ type filter hook forward priority filter - 20 ; policy accept ; }}\n\
         flush chain inet {DEAD_FLOW_TABLE} forward\n\
         add rule inet {DEAD_FLOW_TABLE} forward ct mark and {dead:#010x} == {dead:#010x} drop\n"
    )
}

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
    let snat = CT_MARK_MAPPED_SNAT;
    let hairpin = CT_MARK_HAIRPIN;
    let dnat = CT_MARK_MAPPED_DNAT;
    let mut out = render_forward_guard_setup(table);
    for proto in [Proto::Tcp, Proto::Udp] {
        out.push_str(&format!(
            "add map inet {table} {} {{ type ipv4_addr . inet_service : ipv4_addr . inet_service ; }}\n",
            snat_map_name(proto)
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
         add rule inet {table} natpmp_mark_dnat iifname \"{tun}\" ct mark and {dnat:#010x} == {dnat:#010x} meta l4proto @{ALIVE_SET} ct mark set ct mark or {hairpin:#010x}\n\
         add chain inet {table} natpmp_mark_snat {{ type filter hook postrouting priority srcnat + 10 ; policy accept ; }}\n"
    ));
    for proto in ["tcp", "udp"] {
        out.push_str(&format!(
            "add rule inet {table} natpmp_mark_snat ct state new ct status snat meta l4proto {proto} ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst @natpmp_{proto}_rewrite ct mark set ct mark or {snat:#010x}\n"
        ));
    }
    for proto in ["tcp", "udp"] {
        out.push_str(&format!(
            "add rule inet {table} natpmp_mapping_guard ct mark and {snat:#010x} == {snat:#010x} meta l4proto {proto} ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst != @natpmp_{proto}_rewrite drop\n"
        ));
    }
    let gated = snat | hairpin;
    out.push_str(&format!(
        "add rule inet {table} natpmp_mapping_guard ct mark and {gated:#010x} != 0x00000000 meta l4proto != @{ALIVE_SET} drop\n"
    ));
    out
}

/// Renders the forward guard every mode carries (doc 99, "Translations that
/// outlive a change"): `natpmp_<proto>_live` holds one element per forward,
/// its tunnel address, internal port and public port; a NEW flow the DNAT map
/// translated is marked ([`CT_MARK_MAPPED_DNAT`]) when its translation is
/// exactly a live forward; and every later packet of a marked flow is dropped
/// once that exact forward is gone. A conntrack entry outliving its forward
/// therefore delivers nothing, to the client that left or to the next holder
/// of its address, even one that maps the same internal port on another
/// public port, whether or not the deletion of the entry ever runs.
#[must_use]
pub fn render_forward_guard_setup(table: &str) -> String {
    let dnat = CT_MARK_MAPPED_DNAT;
    let mut out = String::new();
    for proto in [Proto::Tcp, Proto::Udp] {
        out.push_str(&format!(
            "add set inet {table} {} {{ type ipv4_addr . inet_service . inet_service ; }}\n",
            live_set_name(proto)
        ));
    }
    out.push_str(&format!(
        "add chain inet {table} natpmp_mark_dnat\n\
         add chain inet {table} natpmp_mark {{ type filter hook prerouting priority dstnat + 10 ; policy accept ; }}\n\
         add rule inet {table} natpmp_mark ct state new ct status dnat jump natpmp_mark_dnat\n"
    ));
    for proto in ["tcp", "udp"] {
        out.push_str(&format!(
            "add rule inet {table} natpmp_mark_dnat meta l4proto {proto} ct reply ip saddr . ct reply proto-src . ct original proto-dst @natpmp_{proto}_live ct mark set ct mark or {dnat:#010x}\n"
        ));
    }
    out.push_str(&format!(
        "add chain inet {table} natpmp_mapping_guard {{ type filter hook forward priority filter - 5 ; policy accept ; }}\n"
    ));
    for proto in ["tcp", "udp"] {
        out.push_str(&format!(
            "add rule inet {table} natpmp_mapping_guard ct mark and {dnat:#010x} == {dnat:#010x} meta l4proto {proto} ct reply ip saddr . ct reply proto-src . ct original proto-dst != @natpmp_{proto}_live drop\n"
        ));
    }
    out
}

/// Renders the rule a setup without bidirectional mappings adds to the
/// forward guard: such a daemon holds no rewrite, so a flow carrying
/// [`CT_MARK_MAPPED_SNAT`] is a previous daemon's, and every packet of it is
/// dropped. Its entry is kept rather than deleted, so its public port stays
/// taken toward its peer while the peer sends.
#[must_use]
pub fn render_rewrite_free_guard(table: &str) -> String {
    let snat = CT_MARK_MAPPED_SNAT;
    format!(
        "add rule inet {table} natpmp_mapping_guard ct mark and {snat:#010x} == {snat:#010x} drop\n"
    )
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
            "element inet {table} {} {{ {internal_ip} . {dnat_port} . {external_port} }}",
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
            "delete element inet {table} {} {{ {internal_ip} . {dnat_port} . {external_port} }}\n",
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

/// Adds one inbound-only mapping, in either mode: its DNAT and live
/// elements, no source rewrite. The live element lets the guard and the
/// hairpin mark recognise the mapping's flows.
#[must_use]
pub fn render_add_inbound_mapping(
    table: &str,
    proto: Proto,
    external_port: u16,
    internal_ip: Ipv4Addr,
    dnat_port: u16,
) -> String {
    let [dnat, _, live, _] = mapping_elements(
        table,
        proto,
        external_port,
        internal_ip,
        dnat_port,
        Ipv4Addr::UNSPECIFIED,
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
) -> String {
    let [dnat, _, live, _] = mapping_deletes(
        table,
        proto,
        external_port,
        internal_ip,
        dnat_port,
        Ipv4Addr::UNSPECIFIED,
    );
    format!(
        "{}{dnat}{live}",
        render_add_inbound_mapping(table, proto, external_port, internal_ip, dnat_port)
    )
}

/// The script that makes the per-mapping sets and maps hold exactly
/// `mappings`, in one transaction: every one flushed, every element added
/// back. Packets see the old or the new contents, never a gap, as with
/// [`render_sync_client_ips`]. `rewrites` says whether the source-rewrite
/// containers exist (bidirectional mode).
fn render_resync(
    table: &str,
    rewrites: bool,
    public_ip: Ipv4Addr,
    mappings: &[KernelMapping],
) -> String {
    let mut out = String::new();
    for proto in [Proto::Tcp, Proto::Udp] {
        out.push_str(&format!("flush map inet {table} {}\n", map_name(proto)));
        out.push_str(&format!(
            "flush set inet {table} {}\n",
            live_set_name(proto)
        ));
        if rewrites {
            out.push_str(&format!(
                "flush map inet {table} {}\n",
                snat_map_name(proto)
            ));
            out.push_str(&format!(
                "flush set inet {table} {}\n",
                rewrite_set_name(proto)
            ));
        }
    }
    for m in mappings {
        out.push_str(&m.add_script(table, public_ip));
    }
    out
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

    /// Ends the kernel flows `filter` names and returns how many ended
    /// ([`crate::flows`]): a live socket's flows are deleted, so their next
    /// packet is evaluated by the current rules, and every other filter's
    /// flows are marked dead ([`FlowFilter::marks_dead`]).
    /// [`ShellNftExecutor`] runs `conntrack -D` or `conntrack -U`. The
    /// default ends none: an executor that cannot reach conntrack leaves
    /// each flow its old translation until the flow ends on its own.
    ///
    /// Only the backend's flow worker calls it, never under a lock nor inside
    /// a request.
    ///
    /// # Errors
    ///
    /// [`NatPmpError::Backend`] with the reason, redacted: no address and no
    /// port.
    fn end_flows(
        &self,
        filter: &FlowFilter,
    ) -> impl Future<Output = Result<usize, NatPmpError>> + Send {
        let _ = filter;
        async { Ok(0) }
    }

    /// [`Self::end_flows`] bounded by `timeout` instead of
    /// [`crate::flows::CONNTRACK_COMMAND_TIMEOUT`]: the start-up marking
    /// walks a table the previous process may have filled. The default
    /// ignores the bound.
    ///
    /// # Errors
    ///
    /// See [`Self::end_flows`].
    fn end_flows_within(
        &self,
        filter: &FlowFilter,
        timeout: Duration,
    ) -> impl Future<Output = Result<usize, NatPmpError>> + Send {
        let _ = timeout;
        self.end_flows(filter)
    }

    /// Whether [`Self::end_flows`] can work here, asked at start and then
    /// every [`crate::flows::REPROBE_INTERVAL`] while it cannot.
    /// [`ShellNftExecutor`] runs a deletion that matches nothing
    /// ([`crate::flows::PROBE`]), as this process. Without it nothing is
    /// queued and no address is claimed for a deletion: the forward guard
    /// keeps every stale forwarded flow from delivering, no released tunnel
    /// address counts as cleaned, and the kernel state waits for the flows'
    /// own timeouts.
    fn flow_tool_available(&self) -> impl Future<Output = bool> + Send {
        async { true }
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
    /// Every mapping whose elements the kernel may hold, in both modes:
    /// recorded before the transaction that adds them, forgotten only once a
    /// transaction that removes them applied. Every allocation in the
    /// allocator is here, and an address named here stays claimed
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
    /// Flow deletions waiting for the worker, or retried after a failure.
    flows: FlowQueue,
    /// The worker's handle; the worker stops when the last clone goes.
    flow_ends: FlowEnds,
    /// See [`Ops::recently_deleted`].
    deleted: RecentDeletes,
    /// Sweeps run since the start, for the periodic full resync.
    sweeps: Arc<AtomicU64>,
    /// Set when a removal or an install failed: the next sweep resyncs in
    /// full instead of waiting for its period.
    resync_due: Arc<AtomicBool>,
}

type FlowQueue = Arc<FlowShared>;

/// The one clock of the flow deletions: tokio's, so a paused test clock
/// drives the queue's ages and the worker's sleeps alike.
fn clock() -> Instant {
    tokio::time::Instant::now().into_std()
}

/// The deletions a backend queued, shared with its worker
/// ([`run_flow_worker`]), the only place the `conntrack` tool is started.
struct FlowShared {
    queue: parking_lot::Mutex<FlowEndQueue>,
    wake: tokio::sync::Notify,
    closed: AtomicBool,
    tool_available: AtomicBool,
    skipped: AtomicU64,
    /// True while a worker task runs; its drop guard clears it.
    worker_alive: AtomicBool,
    /// How many times the supervisor restarted a worker that ended.
    worker_restarts: AtomicU64,
    /// Sweeps whose resync transaction failed.
    resync_failures: AtomicU64,
    /// Whether the current run of resync failures was already logged.
    resync_warned: AtomicBool,
    /// The addresses being cleaned ([`FlowEnds::clean_address`]): how many
    /// of their two filters are left, and who waits for the outcome.
    cleans: parking_lot::Mutex<std::collections::HashMap<Ipv4Addr, Cleaning>>,
}

/// One address being cleaned.
struct Cleaning {
    left: u8,
    done: Option<tokio::sync::oneshot::Sender<bool>>,
}

impl FlowShared {
    fn new() -> Self {
        Self {
            queue: parking_lot::Mutex::new(FlowEndQueue::new()),
            wake: tokio::sync::Notify::new(),
            closed: AtomicBool::new(false),
            tool_available: AtomicBool::new(true),
            skipped: AtomicU64::new(0),
            worker_alive: AtomicBool::new(false),
            worker_restarts: AtomicU64::new(0),
            resync_failures: AtomicU64::new(0),
            resync_warned: AtomicBool::new(false),
            cleans: parking_lot::Mutex::new(std::collections::HashMap::new()),
        }
    }

    /// The tool stopped working: no deletion is queued from now on, what
    /// waits is dropped (a cleaning answers no), and the worker tries the
    /// tool again every [`crate::flows::REPROBE_INTERVAL`].
    fn tool_unavailable(&self) {
        self.tool_available.store(false, Ordering::Relaxed);
        drop(self.queue.lock().abandon_all());
        for (_, cleaning) in self.cleans.lock().drain() {
            if let Some(done) = cleaning.done {
                let _ = done.send(false);
            }
        }
        tracing::warn!(
            "conntrack keeps failing as this process: deletions stop, no released tunnel address counts as cleaned, and the tool is tried again every minute"
        );
    }

    /// Records how a cleaning filter of `addr` ended; once both ended, or as
    /// soon as one was abandoned, tells whoever waits.
    fn cleaning_finished(&self, addr: Ipv4Addr, outcome: crate::flows::Finished) {
        use crate::flows::Finished;
        let mut cleans = self.cleans.lock();
        let Some(cleaning) = cleans.get_mut(&addr) else {
            return;
        };
        let verdict = match outcome {
            Finished::Retry => return,
            Finished::Abandoned => false,
            Finished::Ended => {
                cleaning.left = cleaning.left.saturating_sub(1);
                if cleaning.left > 0 {
                    return;
                }
                true
            }
        };
        if let Some(cleaning) = cleans.remove(&addr)
            && let Some(done) = cleaning.done
        {
            let _ = done.send(verdict);
        }
    }

    /// Drops the waiting deletions of the flows `mapping` rewrote: it is in
    /// the kernel again, identical, so its flows are valid again.
    fn revive(&self, mapping: &KernelMapping, public: Option<Ipv4Addr>) {
        let mut queue = self.queue.lock();
        if queue.is_empty() {
            return;
        }
        if mapping.rewrite
            && let Some(public) = public
        {
            queue.cancel(&FlowFilter::From {
                proto: mapping.proto,
                addr: mapping.internal_ip,
                port: mapping.dnat_port,
                via: Some(SocketAddrV4::new(public, mapping.external_port)),
            });
        }
    }

    /// Queues `filters` in `lane` and wakes the worker. Called only once the
    /// `nft` change they come from has applied. Without the tool nothing is
    /// queued, so nothing claims an address for a deletion that cannot run.
    fn enqueue(&self, filters: Vec<FlowFilter>, lane: Lane) {
        if filters.is_empty() {
            return;
        }
        if !self.tool_available.load(Ordering::Relaxed) {
            self.skipped
                .fetch_add(filters.len() as u64, Ordering::Relaxed);
            return;
        }
        let now = clock();
        {
            let mut queue = self.queue.lock();
            for filter in filters {
                queue.push(filter, lane, now);
            }
        }
        self.wake.notify_one();
    }

    /// Records the outcome of a sweep's resync: a failure is counted, and
    /// logged once per run of failures with its redacted reason.
    fn resync_outcome(&self, failure: Option<&str>) {
        match failure {
            None => self.resync_warned.store(false, Ordering::Relaxed),
            Some(reason) => {
                self.resync_failures.fetch_add(1, Ordering::Relaxed);
                if !self.resync_warned.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        error = %reason,
                        "the sweep could not resync the per-mapping sets; it removes what it recorded and retries the resync at its next pass"
                    );
                }
            }
        }
    }
}

/// How long the start-up deletion of the pool's flows may take in all
/// ([`end_pool_flows`]). The pool serves no session meanwhile, and the
/// deployer's rollout waits 120 s for a restarted exit to admit one again
/// (warren-core `warren-rollout`, `ADMISSION_BUDGET`), so the deletion stops
/// at 90 s and the exit serves with the fallback: a client then waits at
/// most this plus its own redial backoff (15 s at most).
pub const START_DELETION_BUDGET: Duration = Duration::from_secs(90);

/// Marks dead every flow of the tunnel address `prefixes`, both directions
/// (what they originated, and every flow a forward delivered to them), as
/// this process, after installing the dead-flow guard, and returns whether
/// all of it ran. Nothing is deleted: a deleted entry would free its public
/// port while its remote keeps sending ([`crate::flows`]). Each filter runs
/// once within [`START_DELETION_BUDGET`], and again only when a call was cut
/// short by its bound, on a table the previous process filled. A guard that
/// cannot be installed, or a tool that is missing or refused, ends it at
/// once: the pool then serves without waiting. A deployer calls it once at
/// start, before its address pool hands out a first address: the previous
/// process's flows follow the addresses, and only then is an address never
/// held by this process clean for any session. Awaited, not queued: the pool
/// must not serve before it ran, and its DNAT filter would mark a session's
/// own flows.
pub async fn end_pool_flows<E: NftExecutor>(
    runner: &E,
    prefixes: &[(std::net::IpAddr, u8)],
) -> bool {
    end_pool_flows_within(runner, prefixes, START_DELETION_BUDGET).await
}

/// [`end_pool_flows`] within `budget`. Only a call cut short by its bound
/// ([`crate::flows::CONNTRACK_TIMED_OUT`]) is run again; any other failure
/// ends the deletion at once.
pub async fn end_pool_flows_within<E: NftExecutor>(
    runner: &E,
    prefixes: &[(std::net::IpAddr, u8)],
    budget: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + budget;
    if let Err(reason) = runner.run_script(&render_dead_flow_guard()).await {
        tracing::warn!(
            error = %nft_reason(&reason),
            "the dead-flow guard could not be installed at start: the tunnel pool's flows are not marked"
        );
        return false;
    }
    for &(addr, len) in prefixes {
        // The same two commands the image's launcher runs as root.
        for filter in [
            FlowFilter::Prefix { addr, len },
            FlowFilter::DnatIn { v6: addr.is_ipv6() },
        ] {
            loop {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    tracing::warn!(
                        budget_secs = budget.as_secs(),
                        "marking the tunnel pool's flows dead at start did not finish within its budget"
                    );
                    return false;
                }
                match runner.end_flows_within(&filter, left).await {
                    Ok(_) => break,
                    // A walk cut short by its bound marked part of the
                    // table: run it again with what is left of the budget.
                    Err(NatPmpError::Backend(reason))
                        if reason == crate::flows::CONNTRACK_TIMED_OUT => {}
                    // A tool missing or refused will not do better: the pool
                    // serves at once with the fallback.
                    Err(reason) => {
                        tracing::warn!(error = %reason, "marking the tunnel pool's flows dead at start failed");
                        return false;
                    }
                }
            }
        }
    }
    true
}

/// The backend's flow worker, shared: the one caller of the `conntrack`
/// tool for a process. [`NftablesBackend`] starts one; a deployer without
/// that backend starts its own to clean released tunnel addresses. The
/// worker stops when the last clone goes.
#[derive(Clone)]
pub struct FlowEnds {
    shared: FlowQueue,
    _guard: Arc<FlowWorkerGuard>,
}

impl std::fmt::Debug for FlowEnds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowEnds").finish_non_exhaustive()
    }
}

impl FlowEnds {
    /// Installs the dead-flow guard, probes the tool as this process and
    /// starts the worker under its supervisor.
    pub async fn start<E: NftExecutor + 'static>(runner: Arc<E>) -> Self {
        let shared: FlowQueue = Arc::new(FlowShared::new());
        if !tool_ready(runner.as_ref()).await {
            shared.tool_available.store(false, Ordering::Relaxed);
            tracing::warn!(
                "conntrack cannot end flows as this process, or the dead-flow guard cannot be installed (missing, or not permitted): stale flows are left to the forward guard and their own timeouts, no released tunnel address counts as cleaned, and the tool is tried again every minute"
            );
        }
        tokio::spawn(supervise_flow_worker(runner, Arc::clone(&shared)));
        Self {
            _guard: Arc::new(FlowWorkerGuard(Arc::clone(&shared))),
            shared,
        }
    }

    /// Marks dead every flow of the released tunnel address `addr`, both
    /// directions, in the lowest lane ([`Lane::Clean`]), and answers through
    /// the receiver whether both markings succeeded. `None` while the tool
    /// cannot run. The caller keeps `addr` from every session until the
    /// answer: a deletion running while a session holds the address would
    /// end that session's flows.
    #[must_use]
    pub fn clean_address(&self, addr: Ipv4Addr) -> Option<tokio::sync::oneshot::Receiver<bool>> {
        if !self.shared.tool_available.load(Ordering::Relaxed) {
            return None;
        }
        let (done, answer) = tokio::sync::oneshot::channel();
        self.shared.cleans.lock().insert(
            addr,
            Cleaning {
                left: 2,
                done: Some(done),
            },
        );
        self.shared.enqueue(
            vec![FlowFilter::OrigHost(addr), FlowFilter::ReplyHost(addr)],
            Lane::Clean,
        );
        Some(answer)
    }

    /// The state of the deletions, counts only.
    #[must_use]
    pub fn stats(&self) -> FlowEndStats {
        let queue = self.shared.queue.lock();
        FlowEndStats {
            tool_available: self.shared.tool_available.load(Ordering::Relaxed),
            worker_alive: self.shared.worker_alive.load(Ordering::Relaxed),
            worker_restarts: self.shared.worker_restarts.load(Ordering::Relaxed),
            waiting: queue.len(),
            ended_total: queue.ended_total(),
            abandoned_total: queue.abandoned_total(),
            skipped_total: self.shared.skipped.load(Ordering::Relaxed),
            resync_failures_total: self.shared.resync_failures.load(Ordering::Relaxed),
        }
    }
}

/// Stops the backend's flow worker when the backend goes.
struct FlowWorkerGuard(FlowQueue);

impl Drop for FlowWorkerGuard {
    fn drop(&mut self) {
        self.0.closed.store(true, Ordering::Relaxed);
        self.0.wake.notify_one();
    }
}

/// Clears `worker_alive` when a worker task ends, however it ends.
struct WorkerAlive(FlowQueue);

impl Drop for WorkerAlive {
    fn drop(&mut self) {
        self.0.worker_alive.store(false, Ordering::Relaxed);
    }
}

/// The state of the kernel-flow deletions, for a deployer's metrics. Counts
/// only, never an address or a port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowEndStats {
    /// Whether the `conntrack` tool answered its last probe.
    pub tool_available: bool,
    /// Whether the worker task runs.
    pub worker_alive: bool,
    /// How many times a worker that ended was restarted.
    pub worker_restarts: u64,
    /// Deletions waiting or running.
    pub waiting: usize,
    /// Deletions that succeeded since the start.
    pub ended_total: u64,
    /// Deletions abandoned after their bound since the start.
    pub abandoned_total: u64,
    /// Deletions never queued because the tool is missing.
    pub skipped_total: u64,
    /// Sweeps whose resync transaction failed.
    pub resync_failures_total: u64,
}

/// Whether the worker can end flows as this process: the dead-flow guard
/// installs, and a marking that matches nothing succeeds. A marking without
/// its guard would leave dead flows delivering, so the two count as one.
async fn tool_ready<E: NftExecutor>(runner: &E) -> bool {
    runner.run_script(&render_dead_flow_guard()).await.is_ok() && runner.flow_tool_available().await
}

/// Runs one filter: a marking only once the dead-flow guard applied, so a
/// flow is never marked dead while nothing drops it. A guard that fails
/// fails the call, which the queue retries like any failed call.
async fn end_one<E: NftExecutor>(runner: &E, filter: &FlowFilter) -> Result<usize, NatPmpError> {
    if filter.marks_dead() {
        runner
            .run_script(&render_dead_flow_guard())
            .await
            .map_err(|reason| {
                NatPmpError::Backend(format!(
                    "the dead-flow guard could not be installed: {}",
                    nft_reason(&reason)
                ))
            })?;
    }
    runner.end_flows(filter).await
}

/// Runs the backend's flow worker for as long as the backend lives, and
/// starts a new one whenever it ends: a stopped worker would leave every
/// address that later gets a filter claimed for the life of the process.
/// Before a restart the filter the dead worker was running goes back to
/// waiting.
///
/// The restart only happens in a build that unwinds. Both release profiles
/// set `panic = "abort"` (warrenguard and warren-core `Cargo.toml`), so in
/// production a panic in the worker ends the whole exit process, and s6
/// restarts it; what this loop catches there is a worker that returned.
/// Restarts back off, 0.1 s doubling to 30 s, reset once a worker has run a
/// minute, so a worker that ends at once never spins.
async fn supervise_flow_worker<E: NftExecutor + 'static>(runner: Arc<E>, shared: FlowQueue) {
    const FIRST: Duration = Duration::from_millis(100);
    const CAP: Duration = Duration::from_secs(30);
    const STEADY: Duration = Duration::from_secs(60);
    let mut pause = FIRST;
    loop {
        let started = tokio::time::Instant::now();
        let task = tokio::spawn(run_flow_worker(Arc::clone(&runner), Arc::clone(&shared)));
        let ended = task.await;
        if shared.closed.load(Ordering::Relaxed) {
            return;
        }
        shared.worker_restarts.fetch_add(1, Ordering::Relaxed);
        shared.queue.lock().requeue_in_flight(clock());
        if started.elapsed() >= STEADY {
            pause = FIRST;
        }
        tracing::error!(
            panicked = ended.is_err(),
            pause_ms = u64::try_from(pause.as_millis()).unwrap_or(u64::MAX),
            "the kernel-flow deletion worker ended; restarting it"
        );
        tokio::time::sleep(pause).await;
        if shared.closed.load(Ordering::Relaxed) {
            return;
        }
        pause = (pause * 2).min(CAP);
    }
}

/// The backend's flow worker: runs the queued deletions one at a time, the
/// waiting addresses in turn, with no lock held across a call. A failure is
/// logged once per episode (an episode ends at the next success), as is an
/// abandonment, with no address nor port.
async fn run_flow_worker<E: NftExecutor>(runner: Arc<E>, shared: FlowQueue) {
    shared.worker_alive.store(true, Ordering::Relaxed);
    let _alive = WorkerAlive(Arc::clone(&shared));
    let mut seen_abandoned = shared.queue.lock().abandoned_total();
    let mut warned_failure = false;
    let mut warned_abandon = false;
    let mut warned_guard = false;
    let mut failures_in_a_row = 0u32;
    let mut guard_due = tokio::time::Instant::now() + DEAD_FLOW_GUARD_REASSERT;
    loop {
        if shared.closed.load(Ordering::Relaxed) {
            return;
        }
        if !shared.tool_available.load(Ordering::Relaxed) {
            tokio::select! {
                () = shared.wake.notified() => {}
                () = tokio::time::sleep(crate::flows::REPROBE_INTERVAL) => {}
            }
            if shared.closed.load(Ordering::Relaxed) {
                return;
            }
            if tool_ready(runner.as_ref()).await {
                shared.tool_available.store(true, Ordering::Relaxed);
                tracing::info!("conntrack ends flows as this process again");
            }
            continue;
        }
        // Flows marked dead earlier deliver again if a ruleset reload
        // flushed the guard: put it back on a timer, whatever is queued.
        if tokio::time::Instant::now() >= guard_due {
            guard_due = tokio::time::Instant::now() + DEAD_FLOW_GUARD_REASSERT;
            match runner.run_script(&render_dead_flow_guard()).await {
                Ok(()) => warned_guard = false,
                Err(reason) => {
                    if !warned_guard {
                        tracing::warn!(
                            error = %nft_reason(&reason),
                            "the dead-flow guard could not be installed again; retried every 30 s"
                        );
                        warned_guard = true;
                    }
                }
            }
        }
        let job = {
            let now = clock();
            let mut queue = shared.queue.lock();
            queue.expire(now);
            queue.take(now)
        };
        if let Some((id, filter, lane)) = job {
            let outcome = end_one(runner.as_ref(), &filter).await;
            let finished = shared.queue.lock().finish(id, outcome.is_ok(), clock());
            if lane == Lane::Clean
                && let Some(addr) = filter.addr()
            {
                shared.cleaning_finished(addr, finished);
            }
            match outcome {
                Ok(_) => {
                    warned_failure = false;
                    warned_abandon = false;
                    failures_in_a_row = 0;
                }
                Err(reason) => {
                    if !warned_failure {
                        tracing::warn!(
                            error = %reason,
                            "ending kernel flows failed; retried, and the guards keep them from delivering meanwhile"
                        );
                        warned_failure = true;
                    }
                    failures_in_a_row += 1;
                    if failures_in_a_row >= crate::flows::FAILURES_BEFORE_UNAVAILABLE {
                        shared.tool_unavailable();
                        failures_in_a_row = 0;
                    }
                }
            }
            tokio::time::sleep(crate::flows::FLOW_END_SPACING).await;
        } else {
            let next = shared
                .queue
                .lock()
                .next_ready_at()
                .map(tokio::time::Instant::from_std)
                .map_or(guard_due, |at| at.min(guard_due));
            tokio::select! {
                () = shared.wake.notified() => {}
                () = tokio::time::sleep_until(next) => {}
            }
        }
        let abandoned = shared.queue.lock().abandoned_total();
        if abandoned > seen_abandoned {
            if !warned_abandon {
                tracing::warn!(
                    abandoned_total = abandoned,
                    "kernel flow deletions abandoned after their bound; the forward guard keeps those flows from delivering"
                );
                warned_abandon = true;
            }
            seen_abandoned = abandoned;
        }
    }
}
/// The mappings clients deleted within the rate window, by
/// `(address, internal port, protocol)`.
type RecentDeletes =
    Arc<parking_lot::Mutex<std::collections::HashMap<(Ipv4Addr, u16, Proto), Instant>>>;

type ConsentLedger =
    Arc<parking_lot::Mutex<std::collections::HashMap<(Proto, u16), (Allocation, bool)>>>;

/// One mapping as the kernel may hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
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

    /// `public_ip` is read only for a mapping with the rewrite, which exists
    /// only in bidirectional mode.
    fn add_script(&self, table: &str, public_ip: Ipv4Addr) -> String {
        let (proto, ext, ip, port) = (
            self.proto,
            self.external_port,
            self.internal_ip,
            self.dnat_port,
        );
        if self.rewrite {
            render_add_mapping(table, proto, ext, ip, port, public_ip)
        } else {
            render_add_inbound_mapping(table, proto, ext, ip, port)
        }
    }

    fn absent_script(&self, table: &str, public_ip: Ipv4Addr) -> String {
        let (proto, ext, ip, port) = (
            self.proto,
            self.external_port,
            self.internal_ip,
            self.dnat_port,
        );
        if self.rewrite {
            render_absent_mapping(table, proto, ext, ip, port, public_ip)
        } else {
            render_absent_inbound_mapping(table, proto, ext, ip, port)
        }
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
        // The forward guard rides every setup: a conntrack entry outliving
        // its forward delivers nothing, with or without the option.
        match bidirectional.as_ref() {
            Some(mapping) => setup.push_str(&render_bidirectional_setup(table, mapping)),
            None => {
                setup.push_str(&render_forward_guard_setup(table));
                setup.push_str(&render_rewrite_free_guard(table));
            }
        }
        runner.run_script(&setup).await.map_err(|e| nft_error(&e))?;
        // Conntrack outlives the process. A flow a previous daemon rewrote,
        // forwarded through a mapping or hairpinned keeps that translation,
        // whether or not this one runs the same option or the same mappings.
        // They are not deleted: this setup's sets are empty, so the guard
        // drops every one of them, and a deletion would free their public
        // ports while their remotes keep sending (doc 99, "Start-up"). The
        // deployer marks them dead before its first session.
        let flow_ends = FlowEnds::start(Arc::clone(&runner)).await;
        let flows = Arc::clone(&flow_ends.shared);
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
            flow_ends,
            flows,
            deleted: Arc::default(),
            sweeps: Arc::new(AtomicU64::new(0)),
            resync_due: Arc::new(AtomicBool::new(false)),
        })
    }

    fn ops(&self) -> Ops<E> {
        Ops {
            allocator: Arc::clone(&self.allocator),
            runner: Arc::clone(&self.runner),
            kernel: Arc::clone(&self.kernel),
            table: self.table.clone(),
            public_ip: self.bidirectional.as_ref().map(|m| m.public_ip),
            setup: Arc::clone(&self.setup),
            guard_set: self.portfail_guard.as_ref().map(|g| g.set.clone()),
            guard_ips: Arc::clone(&self.guard_ips),
            consent: Arc::clone(&self.consent),
            flows: Arc::clone(&self.flows),
            deleted: Arc::clone(&self.deleted),
            sweeps: Arc::clone(&self.sweeps),
            resync_due: Arc::clone(&self.resync_due),
        }
    }

    /// The bidirectional configuration this backend was built with, `None`
    /// when its mappings are inbound only. A deployer keys the liveness
    /// heartbeat ([`Self::refresh_liveness`]) on it.
    #[must_use]
    pub fn bidirectional(&self) -> Option<&BidirectionalMapping> {
        self.bidirectional.as_ref()
    }

    /// Whether `addr` must stay out of the address pool: the kernel may still
    /// hold elements of a mapping to it (including one the allocator no
    /// longer holds whose removal has not applied yet), or a deletion of
    /// flows naming it waits or runs ([`crate::flows`]). True in both modes.
    /// A deployer reusing tunnel addresses keeps such an address for its
    /// departed client until this turns false.
    #[must_use]
    pub fn kernel_names_address(&self, addr: Ipv4Addr) -> bool {
        self.kernel.lock().iter().any(|m| m.internal_ip == addr)
            || self.flows.queue.lock().names_address(addr)
    }

    /// The state of the kernel-flow deletions, counts only.
    #[must_use]
    pub fn flow_end_stats(&self) -> FlowEndStats {
        self.flow_ends.stats()
    }

    /// The backend's flow worker, for a deployer that cleans released tunnel
    /// addresses ([`FlowEnds::clean_address`]) on the same worker.
    #[must_use]
    pub fn flow_ends(&self) -> FlowEnds {
        self.flow_ends.clone()
    }

    /// Waits until no flow deletion waits nor runs, at most `within`.
    /// Returns whether the queue emptied. For tests and orderly shutdowns.
    pub async fn flow_ends_settled(&self, within: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + within;
        loop {
            if self.flows.queue.lock().is_empty() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    /// The periodic upkeep of the kernel's mapping state, in both modes; a
    /// deployer calls it on a timer. Under the operation lock: expired
    /// mappings leave the allocator; a table that vanished under the backend
    /// (an `nft` reload flushed the ruleset) is rebuilt; then the per-mapping
    /// sets and maps are made to hold exactly what the allocator backs, in
    /// one transaction ([`render_resync`]), so an element no ledger entry
    /// backs (a removal that failed, a lost result, an edit behind the
    /// daemon's back) is gone at the next pass. If that transaction fails,
    /// the mappings no allocation backs are removed in one batch, then one by
    /// one, each under the lock for a single `nft` call. The flows of every
    /// mapping that left are queued for deletion ([`crate::flows`]).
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
        let ops = self.ops();
        async move { ops.sweep(&operations, now).await }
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
        let operations = Arc::clone(&self.operations);
        let ops = self.ops();
        // Consent exists only with bidirectional mappings: without them no
        // mapping rewrites a source.
        let rewrite = self.bidirectional.is_some() && consents(proto, internal_port, source_port);
        let lifetime_secs = u32::try_from(lifetime.as_secs()).unwrap_or(u32::MAX);
        async move {
            let _operation = operations.lock().await;
            // A request that moves a mapping to another public port, gives
            // it consent, or re-creates a mapping its client deleted within
            // the rate window spends the request budget like a new port: each
            // costs a transaction and kernel-flow deletions, and a loop of
            // them must stop at that rate. Withdrawing consent is never
            // refused (the client stopped asking for the stable port, and
            // keeping it would contradict that), and an unchanged renewal
            // stays free.
            let current = ops.allocator.current_for(client_ip, internal_port, proto);
            let changes = match current.as_ref() {
                Some(c) => {
                    (suggested_external_port != 0 && suggested_external_port != c.external_port)
                        || (rewrite && !ops.consented(c))
                }
                None => ops.recently_deleted(client_ip, internal_port, proto, now),
            };
            if changes {
                ops.allocator.change_allowed_at(client_ip, now)?;
            }
            // `allocate_at_collecting` also surfaces every entry it removed
            // as a side effect (expired mappings swept lazily, a same-tuple
            // mapping reclaimed on refresh): the install removes their
            // elements in the same transaction.
            let outcome = ops.allocator.allocate_at_collecting(
                client_ip,
                proto,
                internal_port,
                suggested_external_port,
                lifetime_secs,
                now,
            );
            let granted = ops.apply(outcome, rewrite).await?;
            if changes {
                ops.allocator.record_change_at(client_ip, now);
            }
            Ok(granted)
        }
    }
}

impl<E: NftExecutor + 'static> NftablesBackend<E> {
    /// The client's delete (`Map` with lifetime 0) at `now`, the clock its
    /// requests read too: a re-created mapping is a change within the rate
    /// window of this instant.
    ///
    /// # Errors
    ///
    /// The `nft` removal failed; the mapping stands.
    pub fn release_by_client_at(
        &self,
        client_ip: Ipv4Addr,
        internal_port: u16,
        proto: Proto,
        now: Instant,
    ) -> impl Future<Output = Result<bool, NatPmpError>> + Send {
        let operations = Arc::clone(&self.operations);
        let ops = self.ops();
        async move {
            let _operation = operations.lock().await;
            let Some(alloc) = ops.allocator.current_for(client_ip, internal_port, proto) else {
                return Ok(false);
            };
            ops.release(&alloc, Lane::Release).await?;
            ops.note_deleted(client_ip, internal_port, proto, now);
            Ok(true)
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
        let operations = Arc::clone(&self.operations);
        let ops = self.ops();
        let alloc = alloc.clone();
        async move {
            let _operation = operations.lock().await;
            ops.release(&alloc, Lane::Reap).await
        }
    }

    fn release_by_client(
        &self,
        client_ip: Ipv4Addr,
        internal_port: u16,
        proto: Proto,
    ) -> impl Future<Output = Result<bool, NatPmpError>> + Send {
        self.release_by_client_at(client_ip, internal_port, proto, Instant::now())
    }

    fn rate_limit_status(&self, client_ip: Ipv4Addr) -> crate::protocol::RateLimitInfo {
        self.allocator.rate_limit_status(client_ip)
    }

    fn restore(&self, entries: Vec<Allocation>) -> impl Future<Output = Vec<Allocation>> + Send {
        let allocator = Arc::clone(&self.allocator);
        let operations = Arc::clone(&self.operations);
        let ops = self.ops();
        async move {
            let _operation = operations.lock().await;
            let mut live = Vec::new();
            for alloc in allocator.restore(entries) {
                // The consent of the request that made a mapping is not
                // saved: a restored mapping is inbound only until its next
                // renewal from the mapped socket.
                ops.note_consent(&alloc, false);
                if let Err(reason) = ops
                    .install(&[], Some(KernelMapping::of(&alloc, false)), Lane::Reap)
                    .await
                {
                    ops.forget_consent(&alloc);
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

/// One sweep in this many resyncs the per-mapping sets in full (every 5 min
/// at the 30 s interval warren-exit uses), besides the pass right after a
/// failed removal or install. The other passes only remove what the backend
/// recorded and no allocation backs, which costs nothing when there is
/// nothing to remove.
pub const RESYNC_EVERY: u64 = 10;

/// Everything a mapping operation needs, cloned out of the backend so a
/// `'static` future can own it. The same in both modes: without
/// bidirectional mappings no record ever carries the rewrite.
struct Ops<E> {
    allocator: Arc<Allocator>,
    runner: Arc<E>,
    kernel: Arc<parking_lot::Mutex<Vec<KernelMapping>>>,
    table: String,
    /// The bidirectional public address; `None` without the feature.
    public_ip: Option<Ipv4Addr>,
    setup: Arc<str>,
    guard_set: Option<String>,
    guard_ips: Arc<parking_lot::Mutex<Vec<Ipv4Addr>>>,
    consent: ConsentLedger,
    flows: FlowQueue,
    deleted: RecentDeletes,
    sweeps: Arc<AtomicU64>,
    resync_due: Arc<AtomicBool>,
}

impl<E: NftExecutor> Ops<E> {
    /// Remembers that a client deleted `(addr, internal_port, proto)`, for
    /// [`Self::recently_deleted`].
    fn note_deleted(&self, addr: Ipv4Addr, internal_port: u16, proto: Proto, now: Instant) {
        let window = Duration::from_secs(warrenguard_config::NATPMP_RATE_LIMIT_WINDOW_SECS);
        let mut deleted = self.deleted.lock();
        deleted.retain(|_, at| now.saturating_duration_since(*at) <= window);
        deleted.insert((addr, internal_port, proto), now);
    }

    /// Whether the client deleted this very mapping within the rate window:
    /// re-creating it is a change, or a client holding the other leg of a
    /// port could map and delete it in a loop for free (the re-add is exempt
    /// from the allocator's budget, since it owns the port).
    fn recently_deleted(
        &self,
        addr: Ipv4Addr,
        internal_port: u16,
        proto: Proto,
        now: Instant,
    ) -> bool {
        let window = Duration::from_secs(warrenguard_config::NATPMP_RATE_LIMIT_WINDOW_SECS);
        self.deleted
            .lock()
            .get(&(addr, internal_port, proto))
            .is_some_and(|at| now.saturating_duration_since(*at) <= window)
    }

    /// The address a rewrite leaves from; only a rewrite reads it, and a
    /// rewrite exists only in bidirectional mode.
    fn public(&self) -> Ipv4Addr {
        self.public_ip.unwrap_or(Ipv4Addr::UNSPECIFIED)
    }

    /// Queues the deletions of the flows a committed change removed or
    /// rewrote: `removed` left the kernel, `added` entered it.
    fn end(&self, removed: &[KernelMapping], added: &[KernelMapping], lane: Lane) {
        for mapping in added {
            self.flows.revive(mapping, self.public_ip);
        }
        self.flows.enqueue(
            transition_ends(removed, added, self.public_ip, lane == Lane::Reap),
            lane,
        );
    }

    /// Whether `alloc`, the allocator's current grant, carries the rewrite.
    fn consented(&self, alloc: &Allocation) -> bool {
        self.consent
            .lock()
            .get(&(alloc.proto, alloc.external_port))
            .is_some_and(|(grant, consented)| grant == alloc && *consented)
    }

    /// What the kernel must hold for `active`: one mapping per allocation,
    /// with the rewrite only for the current grant whose request consented
    /// (never a record that merely shares its key).
    fn ledger_mappings_of(&self, active: &[Allocation]) -> Vec<KernelMapping> {
        let ledger = self.consent.lock();
        let mut seen: HashSet<KernelMapping> = HashSet::with_capacity(active.len());
        let mut out: Vec<KernelMapping> = Vec::with_capacity(active.len());
        for a in active {
            let rewrite = ledger
                .get(&(a.proto, a.external_port))
                .is_some_and(|(grant, consented)| grant == a && *consented);
            let m = KernelMapping::of(a, rewrite);
            if seen.insert(m) {
                out.push(m);
            }
        }
        out
    }

    fn ledger_mappings(&self) -> Vec<KernelMapping> {
        self.ledger_mappings_of(&self.allocator.snapshot_active())
    }

    /// The body of `sweep_expired_at`, under the operation lock for at most
    /// three `nft` calls at a time, then for one call per mapping retried on
    /// its own. Every pass removes what it recorded and no allocation backs;
    /// one pass in [`RESYNC_EVERY`], and the next pass after any removal or
    /// install failed, also resyncs the per-mapping sets in full, which is
    /// what removes an element no record names.
    async fn sweep(
        &self,
        operations: &tokio::sync::Mutex<()>,
        now: Instant,
    ) -> Result<(), NatPmpError> {
        let unconfirmed = {
            let _operation = operations.lock().await;
            self.allocator.sweep_expired_at(now);
            let active = self.allocator.snapshot_active();
            let slots: HashMap<(Proto, u16), &Allocation> = active
                .iter()
                .map(|a| ((a.proto, a.external_port), a))
                .collect();
            self.consent
                .lock()
                .retain(|slot, (grant, _)| slots.get(slot).is_some_and(|a| *a == grant));
            if self.table_missing().await {
                return self.rebuild().await.map_err(NatPmpError::Backend);
            }
            let pass = self.sweeps.fetch_add(1, Ordering::Relaxed) + 1;
            let full =
                self.resync_due.swap(false, Ordering::Relaxed) || pass.is_multiple_of(RESYNC_EVERY);
            if full {
                let before = self.records();
                let desired = self.ledger_mappings_of(&active);
                let script = render_resync(
                    &self.table,
                    self.public_ip.is_some(),
                    self.public(),
                    &desired,
                );
                match self.runner.run_script(&script).await {
                    Ok(()) => {
                        *self.kernel.lock() = desired.clone();
                        self.end(&before, &desired, Lane::Reap);
                        self.flows.resync_outcome(None);
                        return Ok(());
                    }
                    Err(stderr) => {
                        self.flows.resync_outcome(Some(&nft_reason(&stderr)));
                        self.resync_due.store(true, Ordering::Relaxed);
                    }
                }
            }
            let unconfirmed = self.unconfirmed_of(&active);
            if unconfirmed.is_empty() {
                return Ok(());
            }
            let script: String = unconfirmed
                .iter()
                .map(|m| m.absent_script(&self.table, self.public()))
                .collect();
            if self.runner.run_script(&script).await.is_ok() {
                let gone: HashSet<KernelMapping> = unconfirmed.iter().copied().collect();
                self.kernel.lock().retain(|m| !gone.contains(m));
                self.end(&unconfirmed, &[], Lane::Reap);
                return Ok(());
            }
            unconfirmed
        };
        // One by one, each under the lock for a single `nft` call, so
        // NAT-PMP requests go through between them.
        let mut left = unconfirmed.len().saturating_sub(MAX_SWEEP_RETRIES);
        for m in unconfirmed.iter().take(MAX_SWEEP_RETRIES) {
            let _operation = operations.lock().await;
            if self.unconfirmed().contains(m) && !self.remove_one(m).await {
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

    fn records(&self) -> Vec<KernelMapping> {
        self.kernel.lock().clone()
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
        self.unconfirmed_of(&self.allocator.snapshot_active())
    }

    /// [`Self::unconfirmed`] against `active`, in one pass over each.
    fn unconfirmed_of(&self, active: &[Allocation]) -> Vec<KernelMapping> {
        let backed: HashSet<(Proto, u16, Ipv4Addr, u16)> = active
            .iter()
            .map(|a| (a.proto, a.external_port, a.internal_ip, dnat_port(a)))
            .collect();
        let mut seen: HashSet<KernelMapping> = HashSet::new();
        let mut out: Vec<KernelMapping> = Vec::new();
        for m in self.kernel.lock().iter() {
            let key = (m.proto, m.external_port, m.internal_ip, m.dnat_port);
            if !backed.contains(&key) && seen.insert(*m) {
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
    async fn apply(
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
            let _ = self.install(&outcome.evicted, None, Lane::Change).await;
            return Err(NatPmpError::Backend(
                "too many removals have not applied; refusing new mappings until a sweep clears them"
                    .into(),
            ));
        }
        let granted = outcome.result.as_ref().ok().map(|alloc| {
            self.note_consent(alloc, rewrite);
            KernelMapping::of(alloc, rewrite)
        });
        match self.install(&outcome.evicted, granted, Lane::Change).await {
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
    /// Once the transaction applied, the flows of what it replaced or
    /// rewrote are queued for deletion, computed from `replaced` and
    /// `granted` alone.
    ///
    /// On failure, a table that is gone (an `nft` reload flushed it) is
    /// rebuilt from the allocator, `granted` included; otherwise every
    /// mapping involved is removed on its own, and those whose removal fails
    /// stay recorded. Returns the redacted reason.
    async fn install(
        &self,
        evicted: &[Allocation],
        granted: Option<KernelMapping>,
        lane: Lane,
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
                .map(|m| m.absent_script(&self.table, self.public()))
                .collect();
            if let Some(g) = granted {
                script.push_str(&g.add_script(&self.table, self.public()));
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
            {
                let mut held = self.kernel.lock();
                held.retain(|m| !replaced.contains(m));
                if let Some(g) = granted
                    && !held.contains(&g)
                {
                    held.push(g);
                }
            }
            self.end(&replaced, granted.as_slice(), lane);
            return Ok(());
        };
        if self.table_missing().await && self.rebuild().await.is_ok() {
            return Ok(());
        }
        self.resync_due.store(true, Ordering::Relaxed);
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
    /// slot's current holder. Once the removal applied, its flows are queued
    /// for deletion.
    async fn release(&self, alloc: &Allocation, lane: Lane) -> Result<(), NatPmpError> {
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
                .map(|m| m.absent_script(&self.table, self.public()))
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
                self.end(&targets, &[], lane);
                if is_current {
                    self.release_grant(alloc);
                }
                let _ = self.rebuild().await;
                return Ok(());
            }
            self.kernel.lock().retain(|m| !targets.contains(m));
            self.end(&targets, &[], lane);
        }
        if is_current {
            self.release_grant(alloc);
        }
        Ok(())
    }

    /// Removes one mapping in its own transaction, forgetting it and queuing
    /// its flows' deletion if the removal applied. Returns whether it did.
    async fn remove_one(&self, m: &KernelMapping) -> bool {
        match self
            .runner
            .run_script(&m.absent_script(&self.table, self.public()))
            .await
        {
            Ok(()) => {
                self.kernel.lock().retain(|k| k != m);
                self.end(std::slice::from_ref(m), &[], Lane::Reap);
                true
            }
            Err(stderr) => {
                self.resync_due.store(true, Ordering::Relaxed);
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
    /// script (which resets the table), every allocation's elements
    /// ([`Self::ledger_mappings`]), and the Port Fail guard's last set. The
    /// flush took every element with it, so afterwards the records are
    /// exactly the allocations and no address stays claimed for a removal;
    /// the flows of every record not restored are queued for deletion.
    async fn rebuild(&self) -> Result<(), String> {
        let mappings = self.ledger_mappings();
        let mut script = self.setup.to_string();
        for m in &mappings {
            script.push_str(&m.add_script(&self.table, self.public()));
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
                let before = std::mem::replace(&mut *self.kernel.lock(), mappings.clone());
                self.end(&before, &mappings, Lane::Reap);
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

/// The kernel flows to end when the mappings `removed` left the kernel and
/// `added` entered it, in one committed change. Both lists are what the
/// change itself replaced and granted, never a scan of the whole table.
///
/// For a mapping a client's own change took away while it carried the
/// rewrite (`by_the_exit` false): the flows the rewrite translated, unless
/// its replacement carries the same rewrite. For a mapping that arrived with
/// the rewrite: every flow of its socket, so a flow opened before
/// (masqueraded, or on a previous port) takes the mapping at its next
/// packet. Nothing else is deleted: the forwarded flows of a mapping that
/// left, and the rewritten flows of one the exit removed, stay under the
/// forward guard, holding their public ports. A renewal that changes nothing
/// ends nothing. Every filter names one socket of the mapping's own address.
fn transition_ends(
    removed: &[KernelMapping],
    added: &[KernelMapping],
    public: Option<Ipv4Addr>,
    by_the_exit: bool,
) -> Vec<FlowFilter> {
    let removed_set: HashSet<&KernelMapping> = removed.iter().collect();
    let added_set: HashSet<&KernelMapping> = added.iter().collect();
    // The arrivals by forward: the successor of a mapping that left is the
    // arrival with the same port to the same socket.
    let arrivals: HashMap<(Proto, Ipv4Addr, u16, u16), &KernelMapping> = added
        .iter()
        .filter(|m| !removed_set.contains(m))
        .map(|m| ((m.proto, m.internal_ip, m.dnat_port, m.external_port), m))
        .collect();
    let mut out = Vec::new();
    let mut left: HashSet<&KernelMapping> = HashSet::new();
    for r in removed.iter().filter(|m| !added_set.contains(m)) {
        if !left.insert(r) {
            continue;
        }
        let successor = arrivals
            .get(&(r.proto, r.internal_ip, r.dnat_port, r.external_port))
            .copied();
        // The flows forwarded through a mapping that left are kept: the
        // guard drops them, and their entries keep their public port from
        // another key while their peers keep sending. Its rewritten flows
        // are deleted only for a client's own change, whose socket needs its
        // 5-tuple back to take the masquerade; the exit's own removal (an
        // expiry, the reaper, a revocation, a resync, a rebuild) keeps them
        // dead under the guard the same way.
        if !by_the_exit
            && r.rewrite
            && let Some(public) = public
            && !successor.is_some_and(|g| g.rewrite)
        {
            out.push(FlowFilter::From {
                proto: r.proto,
                addr: r.internal_ip,
                port: r.dnat_port,
                via: Some(SocketAddrV4::new(public, r.external_port)),
            });
        }
    }
    let mut given: HashSet<(Proto, Ipv4Addr, u16)> = HashSet::new();
    for g in added
        .iter()
        .filter(|m| !removed_set.contains(m) && m.rewrite)
    {
        if given.insert((g.proto, g.internal_ip, g.dnat_port)) {
            out.push(FlowFilter::From {
                proto: g.proto,
                addr: g.internal_ip,
                port: g.dnat_port,
                via: None,
            });
        }
    }
    // Distinct mappings give distinct filters, but a socket-wide filter may
    // cover a scoped one of the same socket: drop those, in one pass.
    let wide: HashSet<(Proto, Ipv4Addr, u16)> = given;
    out.retain(|f| match f {
        FlowFilter::From {
            proto,
            addr,
            port,
            via: Some(_),
        } => !wide.contains(&(*proto, *addr, *port)),
        _ => true,
    });
    out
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
#[cfg_attr(not(target_os = "linux"), allow(dead_code))] // the shell executor is Linux-only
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

    fn end_flows(
        &self,
        filter: &FlowFilter,
    ) -> impl Future<Output = Result<usize, NatPmpError>> + Send {
        let args = crate::flows::conntrack_args(filter);
        async move {
            let mut command = warrenguard_systool::SystemTool::Conntrack
                .tokio_command()
                .map_err(|e| NatPmpError::Backend(format!("failed to spawn conntrack: {e}")))?;
            command.args(&args);
            run_conntrack_command(command, crate::flows::CONNTRACK_COMMAND_TIMEOUT).await
        }
    }

    fn end_flows_within(
        &self,
        filter: &FlowFilter,
        timeout: Duration,
    ) -> impl Future<Output = Result<usize, NatPmpError>> + Send {
        let args = crate::flows::conntrack_args(filter);
        async move {
            let mut command = warrenguard_systool::SystemTool::Conntrack
                .tokio_command()
                .map_err(|e| NatPmpError::Backend(format!("failed to spawn conntrack: {e}")))?;
            command.args(&args);
            run_conntrack_command(command, timeout).await
        }
    }

    async fn flow_tool_available(&self) -> bool {
        // A real deletion that matches nothing, as this process will run
        // them: it proves the binary, the netlink module and this user's
        // capabilities together, which `--version` does not.
        self.end_flows(&crate::flows::PROBE).await.is_ok()
    }
}

/// Runs a `conntrack -D` and reads its outcome. Its stdout, the deleted
/// entries with their addresses and ports, goes to the null device: it is
/// never read, and an unread pipe would stall a large deletion.
#[cfg(target_os = "linux")]
async fn run_conntrack_command(
    mut command: tokio::process::Command,
    timeout: Duration,
) -> Result<usize, NatPmpError> {
    use std::process::Stdio;

    command
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let child = command
        .spawn()
        .map_err(|e| NatPmpError::Backend(format!("failed to spawn conntrack: {e}")))?;
    let output = tokio::time::timeout(timeout, child.wait_with_output())
        .await
        .map_err(|_| NatPmpError::Backend(crate::flows::CONNTRACK_TIMED_OUT.to_string()))?
        .map_err(|e| NatPmpError::Backend(format!("failed to wait for conntrack: {e}")))?;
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

        assert_eq!(
            result.map_err(|e| e.to_string()),
            Err(NatPmpError::Backend("conntrack timed out".to_string()).to_string())
        );
    }

    #[tokio::test]
    async fn conntrack_s_answer_is_read_from_its_stderr_and_its_stdout_never() {
        // A deletion of many entries lists every one on stdout, far more than
        // a pipe holds: piped and unread, the process would block on its
        // write and the call would time out.
        let mut command = warrenguard_systool::SystemTool::Sh
            .tokio_command()
            .expect("every Linux host has a shell");
        command.arg("-c").arg(
            "i=0; while [ $i -lt 4000 ]; do \
               echo 'udp 17 29 src=10.66.0.42 dst=198.51.100.7 sport=40001 dport=3478 src=198.51.100.7'; \
               i=$((i+1)); done; \
             echo 'conntrack v1.4.8 (conntrack-tools): 4000 flow entries have been deleted.' >&2; exit 0",
        );
        assert_eq!(
            run_conntrack_command(command, Duration::from_secs(5))
                .await
                .ok(),
            Some(4000)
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
