//! Bidirectional port-forward mappings (RFC 6886 section 3.3): a live mapping
//! whose requester holds its socket also rewrites the SOURCE of what that
//! socket sends, and a session of the same exit may reach a forwarded port
//! (hairpin).
//!
//! Two layers of proof. The render tests pin the nft text of every script. The
//! lifecycle tests drive the real backend against [`KernelModel`], an executor
//! that applies each script the way the kernel applies an `nft -f -`
//! transaction (all or nothing, `add` of an existing key with other data and
//! `delete` of a missing key both abort it), and check after EVERY script that
//! the elements of a mapping are coherent: a DNAT element and its live twin
//! exist together or not at all, and a rewrite element never exists without
//! both. The packet-level proof (what a peer actually sees) is the netns test
//! of the deployer, which loads these scripts into a real kernel.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use warrenguard_natpmp_server::flows::{FLOW_END_BURST, FlowFilter};
use warrenguard_natpmp_server::nftables::{
    BidirectionalMapping, CT_MARK_HAIRPIN, CT_MARK_MAPPED_DNAT, CT_MARK_MAPPED_SNAT,
    HAIRPIN_SOURCE_PORT_MAX, HAIRPIN_SOURCE_PORT_MIN, NftExecutor, NftablesBackend,
    render_absent_inbound_mapping, render_absent_mapping, render_add_inbound_mapping,
    render_add_mapping, render_bidirectional_setup, render_delete_mapping, render_liveness_refresh,
};
use warrenguard_natpmp_server::{Allocation, PortForwardingBackend, Proto};

const PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);
const ALICE: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 42);
const BOB: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 99);
const LIFETIME: Duration = Duration::from_secs(600);
const LONG: Duration = Duration::from_secs(3600);

fn mapping() -> BidirectionalMapping {
    BidirectionalMapping::new(PUBLIC, "warren0")
}

fn setup() -> String {
    render_bidirectional_setup("warren", &mapping())
}

fn rule_lines(script: &str) -> Vec<&str> {
    script
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("add rule "))
        .collect()
}

fn from(ip: Ipv4Addr, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(ip, port)
}

// ---------------------------------------------------------------- render ---

#[test]
fn the_source_rewrite_runs_ahead_of_the_image_masquerade() {
    // Two nat chains on one hook: the first that binds a translation wins and
    // a deployer's `masquerade fully-random` chain (priority srcnat) would be
    // skipped only if this one runs before it.
    let s = setup();
    assert!(
        s.contains(
            "add chain inet warren postrouting_natpmp { type nat hook postrouting priority srcnat - 10 ; policy accept ; }"
        ),
        "the mapping SNAT must sit ahead of the image masquerade, got:\n{s}"
    );
}

#[test]
fn the_only_source_rewrites_are_the_mapping_lookups_and_the_hairpin_fallback() {
    let s = setup();
    let snat: Vec<&str> = rule_lines(&s)
        .into_iter()
        .filter(|l| {
            l.contains(" snat ip to ") || l.contains(" snat to ") || l.contains("masquerade")
        })
        .collect();
    assert_eq!(
        snat,
        vec![
            format!(
                "add rule inet warren postrouting_natpmp oifname \"warren0\" ct mark and {h:#010x} == {h:#010x} meta l4proto {{ tcp, udp }} snat ip to 203.0.113.1:1024-49151 fully-random",
                h = CT_MARK_HAIRPIN
            )
            .as_str(),
            "add rule inet warren natpmp_snat meta l4proto tcp snat ip to ip saddr . tcp sport map @natpmp_tcp_snat",
            "add rule inet warren natpmp_snat meta l4proto udp snat ip to ip saddr . udp sport map @natpmp_udp_snat",
        ],
        "an unmapped socket must fall through to the image masquerade untouched; only a \
         flow carrying the hairpin mark is rewritten without a mapping"
    );
}

#[test]
fn an_unrewritten_hairpin_leaves_from_the_public_address_below_the_forwarded_range() {
    // The owner of a forwarded port must never see a non-global source for a
    // caller of its own exit, nor a source port it could mistake for a
    // forwarded one. The rule follows the gated jump (a mapped caller is
    // rewritten to its own mapping first) and is not itself behind the gate:
    // the mark it matches already is.
    let s = setup();
    let chain: Vec<&str> = rule_lines(&s)
        .into_iter()
        .filter(|l| l.starts_with("add rule inet warren postrouting_natpmp "))
        .collect();
    assert_eq!(
        chain,
        vec![
            "add rule inet warren postrouting_natpmp meta l4proto @natpmp_alive jump natpmp_snat",
            &format!(
                "add rule inet warren postrouting_natpmp oifname \"warren0\" ct mark and {h:#010x} == {h:#010x} meta l4proto {{ tcp, udp }} snat ip to 203.0.113.1:{HAIRPIN_SOURCE_PORT_MIN}-{HAIRPIN_SOURCE_PORT_MAX} fully-random",
                h = CT_MARK_HAIRPIN
            ),
        ]
    );
    // A fallback source port never equals a forwarded external port, and is
    // never a privileged one.
    const _: () = assert!(HAIRPIN_SOURCE_PORT_MAX < warrenguard_config::NATPMP_EXTERNAL_PORT_MIN);
    const _: () = assert!(HAIRPIN_SOURCE_PORT_MIN >= 1024);
}

#[test]
fn the_source_rewrite_and_the_hairpin_mark_lapse_with_the_daemon() {
    // A daemon that dies stops refreshing `natpmp_alive`; once its element
    // times out, mapped sockets fall back to the masquerade and no flow is
    // marked for the hairpin, which is today's behaviour.
    let s = setup();
    assert!(
        s.contains("add set inet warren natpmp_alive { type inet_proto ; flags timeout ; }"),
        "{s}"
    );
    assert!(
        s.contains(
            "add rule inet warren postrouting_natpmp meta l4proto @natpmp_alive jump natpmp_snat"
        ),
        "the source rewrite must be reachable only while the daemon is alive, got:\n{s}"
    );
    let setters: Vec<&str> = rule_lines(&s)
        .into_iter()
        .filter(|l| l.contains(&format!("or {CT_MARK_HAIRPIN:#010x}")))
        .collect();
    assert_eq!(
        setters.len(),
        1,
        "exactly one rule sets the hairpin mark, got {setters:?}"
    );
    assert!(
        setters[0].contains("meta l4proto @natpmp_alive"),
        "the hairpin mark must lapse with the daemon, got {}",
        setters[0]
    );
    assert!(
        s.contains("add element inet warren natpmp_alive { tcp timeout 45s, udp timeout 45s }"),
        "setup arms the liveness gate in the same transaction, got:\n{s}"
    );
}

#[test]
fn the_hairpin_mark_needs_a_tunnel_flow_dnated_by_a_live_mapping() {
    let s = setup();
    let rules = rule_lines(&s);
    assert!(
        rules.contains(
            &"add rule inet warren natpmp_mark ct state new ct status dnat jump natpmp_mark_dnat"
        ),
        "{s}"
    );
    for proto in ["tcp", "udp"] {
        let expected = format!(
            "add rule inet warren natpmp_mark_dnat meta l4proto {proto} ct reply ip saddr . ct reply proto-src . ct original ip daddr . ct original proto-dst @natpmp_{proto}_live ct mark set ct mark or {CT_MARK_MAPPED_DNAT:#010x}"
        );
        assert!(
            rules.contains(&expected.as_str()),
            "a flow is marked as mapped only when its translation is exactly a live \
             mapping, got:\n{s}"
        );
    }
    let hairpin = format!(
        "add rule inet warren natpmp_mark_dnat iifname \"warren0\" ct mark and {m:#010x} == {m:#010x} meta l4proto @natpmp_alive ct mark set ct mark or {h:#010x}",
        m = CT_MARK_MAPPED_DNAT,
        h = CT_MARK_HAIRPIN
    );
    assert!(rules.contains(&hairpin.as_str()), "{s}");
}

#[test]
fn a_flow_outliving_its_mapping_is_dropped() {
    let s = setup();
    let drops: Vec<&str> = rule_lines(&s)
        .into_iter()
        .filter(|l| l.ends_with(" drop"))
        .collect();
    assert_eq!(drops.len(), 5, "{drops:?}");
    for proto in ["tcp", "udp"] {
        assert!(drops.contains(&format!(
            "add rule inet warren natpmp_mapping_guard ct mark and {m:#010x} == {m:#010x} meta l4proto {proto} ct reply ip saddr . ct reply proto-src . ct original ip daddr . ct original proto-dst != @natpmp_{proto}_live drop",
            m = CT_MARK_MAPPED_DNAT
        ).as_str()));
        assert!(drops.contains(&format!(
            "add rule inet warren natpmp_mapping_guard ct mark and {m:#010x} == {m:#010x} meta l4proto {proto} ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst != @natpmp_{proto}_rewrite drop",
            m = CT_MARK_MAPPED_SNAT
        ).as_str()));
    }
    for d in &drops {
        assert!(
            d.contains("ct mark and "),
            "every drop is scoped to a flow a mapping translated, never a blanket drop: {d}"
        );
    }
}

#[test]
fn a_flow_the_mapping_snat_translated_is_marked_after_the_nat_chains() {
    let s = setup();
    assert!(s.contains(
        "add chain inet warren natpmp_mark_snat { type filter hook postrouting priority srcnat + 10 ; policy accept ; }"
    ));
    assert!(rule_lines(&s).contains(&format!(
        "add rule inet warren natpmp_mark_snat ct state new ct status snat meta l4proto udp ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst @natpmp_udp_rewrite ct mark set ct mark or {CT_MARK_MAPPED_SNAT:#010x}"
    ).as_str()));
}

#[test]
fn the_mark_bits_are_distinct_single_bits() {
    let marks = [CT_MARK_MAPPED_SNAT, CT_MARK_MAPPED_DNAT, CT_MARK_HAIRPIN];
    for m in marks {
        assert_eq!(m.count_ones(), 1, "{m:#x}");
    }
    assert_eq!(
        CT_MARK_MAPPED_SNAT | CT_MARK_MAPPED_DNAT | CT_MARK_HAIRPIN,
        CT_MARK_MAPPED_SNAT ^ CT_MARK_MAPPED_DNAT ^ CT_MARK_HAIRPIN,
        "the three marks must not overlap"
    );
}

#[test]
fn add_mapping_installs_its_four_elements_together() {
    assert_eq!(
        render_add_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC),
        "add element inet warren natpmp_udp_dnat { 60001 : 10.66.0.42 . 40001 }\n\
         add element inet warren natpmp_udp_snat { 10.66.0.42 . 40001 : 203.0.113.1 . 60001 }\n\
         add element inet warren natpmp_udp_live { 10.66.0.42 . 40001 . 203.0.113.1 . 60001 }\n\
         add element inet warren natpmp_udp_rewrite { 10.66.0.42 . 40001 . 203.0.113.1 . 60001 }\n"
    );
}

#[test]
fn an_inbound_mapping_installs_no_rewrite() {
    assert_eq!(
        render_add_inbound_mapping("warren", Proto::Tcp, 60_001, ALICE, 40_001, PUBLIC),
        "add element inet warren natpmp_tcp_dnat { 60001 : 10.66.0.42 . 40001 }\n\
         add element inet warren natpmp_tcp_live { 10.66.0.42 . 40001 . 203.0.113.1 . 60001 }\n"
    );
}

#[test]
fn delete_mapping_removes_its_four_elements_together() {
    assert_eq!(
        render_delete_mapping("warren", Proto::Tcp, 60_001, ALICE, 40_001, PUBLIC),
        "delete element inet warren natpmp_tcp_dnat { 60001 }\n\
         delete element inet warren natpmp_tcp_snat { 10.66.0.42 . 40001 }\n\
         delete element inet warren natpmp_tcp_live { 10.66.0.42 . 40001 . 203.0.113.1 . 60001 }\n\
         delete element inet warren natpmp_tcp_rewrite { 10.66.0.42 . 40001 . 203.0.113.1 . 60001 }\n"
    );
}

#[test]
fn absent_mapping_removes_what_exists_and_tolerates_what_does_not() {
    let absent = render_absent_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC);
    let add = render_add_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC);

    let mut present = Elements::new();
    KernelModel::apply(&mut present, &add).expect("install");
    assert_eq!(present.len(), 4);
    KernelModel::apply(&mut present, &absent).expect("removing a present mapping applies");
    assert!(present.is_empty(), "{present:?}");

    let mut empty = Elements::new();
    KernelModel::apply(&mut empty, &absent).expect("removing a missing mapping applies too");
    assert!(empty.is_empty(), "{empty:?}");

    let mut inbound = Elements::new();
    KernelModel::apply(
        &mut inbound,
        &render_add_inbound_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC),
    )
    .expect("install inbound");
    KernelModel::apply(
        &mut inbound,
        &render_absent_inbound_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC),
    )
    .expect("removing an inbound mapping applies");
    assert!(inbound.is_empty(), "{inbound:?}");
}

#[test]
fn liveness_refresh_restarts_the_timeout() {
    // A plain `add` of an existing element keeps its old expiry on some
    // kernels; add, delete, add in one transaction always restarts it.
    assert_eq!(
        render_liveness_refresh("warren", Duration::from_secs(45)),
        "add element inet warren natpmp_alive { tcp, udp }\n\
         delete element inet warren natpmp_alive { tcp, udp }\n\
         add element inet warren natpmp_alive { tcp timeout 45s, udp timeout 45s }\n"
    );
}

// ------------------------------------------------------------- lifecycle ---

/// What the kernel holds for the three mapping element families, keyed by
/// `(set, key)`.
type Elements = BTreeMap<(String, String), Option<String>>;

/// An `NftExecutor` that applies scripts transactionally, as the kernel does.
#[derive(Default)]
struct KernelModel {
    elements: Mutex<Elements>,
    scripts: Mutex<Vec<String>>,
    failures_left: Mutex<usize>,
    violations: Mutex<Vec<String>>,
    /// Whether the daemon's table exists; the setup script creates it.
    table: Mutex<bool>,
    /// Every script fails while set, as with a wedged `nft`.
    fail_all: Mutex<bool>,
    /// The first script containing one of these fails, once each.
    fail_containing: Mutex<Vec<String>>,
    /// Each element script takes this long.
    delay: Mutex<Duration>,
    /// Every flow deletion the backend asked for, in order.
    ends: Mutex<Vec<FlowFilter>>,
    /// The next flow deletions fail, as a missing `conntrack` would.
    end_failures_left: Mutex<usize>,
}

impl KernelModel {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn arm_failure(&self) {
        self.arm_failures(1);
    }

    /// The next `n` scripts fail without applying anything.
    fn arm_failures(&self, n: usize) {
        *self.failures_left.lock() = n;
    }

    /// An `nft` reload flushing the whole ruleset under the daemon.
    fn flush_ruleset(&self) {
        self.elements.lock().clear();
        *self.table.lock() = false;
    }

    fn has_table(&self) -> bool {
        *self.table.lock()
    }

    fn scripts(&self) -> Vec<String> {
        self.scripts.lock().clone()
    }

    fn elements(&self) -> Elements {
        self.elements.lock().clone()
    }

    fn holds(&self, set: &str, key: &str) -> bool {
        self.elements
            .lock()
            .contains_key(&(set.to_string(), key.to_string()))
    }

    /// Whether the kernel rewrites the source of `ip:port` (`proto`).
    fn rewrites(&self, proto: &str, ip: Ipv4Addr, port: u16) -> bool {
        self.holds(&format!("natpmp_{proto}_snat"), &format!("{ip} . {port}"))
    }

    fn apply(state: &mut Elements, script: &str) -> Result<(), String> {
        for line in script.lines().map(str::trim) {
            if line.starts_with("delete table") {
                state.clear();
                continue;
            }
            let toks: Vec<&str> = line.splitn(6, ' ').collect();
            if toks.len() < 6 || toks[1] != "element" {
                continue;
            }
            let set = toks[4];
            if !set.ends_with("_dnat")
                && !set.ends_with("_snat")
                && !set.ends_with("_live")
                && !set.ends_with("_rewrite")
            {
                continue;
            }
            let body = toks[5].trim_start_matches('{').trim_end_matches('}').trim();
            let (key, value) = match body.split_once(" : ") {
                Some((k, v)) => (k.to_string(), Some(v.to_string())),
                None => (body.to_string(), None),
            };
            let slot = (set.to_string(), key);
            match toks[0] {
                "add" => match state.get(&slot) {
                    Some(existing) if *existing != value => {
                        return Err(format!(
                            "Error: Could not process rule: File exists\n{line}"
                        ));
                    }
                    Some(_) => {}
                    None => {
                        state.insert(slot, value);
                    }
                },
                "delete" => {
                    if state.remove(&slot).is_none() {
                        return Err(format!(
                            "Error: Could not process rule: No such file or directory\n{line}"
                        ));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Every DNAT element has its live twin and every live element its DNAT
    /// element; every rewrite element belongs to a mapping whose DNAT and
    /// live elements both exist.
    fn coherence_violations(state: &Elements) -> Vec<String> {
        let mut out = Vec::new();
        let mut live_expected = BTreeMap::new();
        for ((set, key), value) in state {
            if let Some(proto) = set.strip_suffix("_dnat") {
                let value = value.clone().unwrap_or_default();
                let (ip, port) = value.split_once(" . ").unwrap_or_default();
                live_expected.insert(
                    (
                        format!("{proto}_live"),
                        format!("{ip} . {port} . {PUBLIC} . {key}"),
                    ),
                    None,
                );
            }
        }
        let live_actual: Elements = state
            .iter()
            .filter(|((set, _), _)| set.ends_with("_live"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if live_actual != live_expected {
            out.push(format!(
                "live elements {live_actual:?} do not match the DNAT elements {live_expected:?}"
            ));
        }
        for ((set, key), value) in state {
            let Some(proto) = set.strip_suffix("_snat") else {
                continue;
            };
            let value = value.clone().unwrap_or_default();
            let ext = value.rsplit(" . ").next().unwrap_or_default();
            let dnat = (format!("{proto}_dnat"), ext.to_string());
            if state.get(&dnat) != Some(&Some(key.clone())) {
                out.push(format!(
                    "rewrite {key} : {value} has no DNAT element forwarding {ext} to it"
                ));
            }
            let twin = (format!("{proto}_rewrite"), format!("{key} . {value}"));
            if !state.contains_key(&twin) {
                out.push(format!("rewrite {key} : {value} has no rewrite-set twin"));
            }
        }
        for (set, key) in state.keys() {
            let Some(proto) = set.strip_suffix("_rewrite") else {
                continue;
            };
            let parts: Vec<&str> = key.split(" . ").collect();
            let snat = (
                format!("{proto}_snat"),
                format!("{} . {}", parts[0], parts[1]),
            );
            if state.get(&snat) != Some(&Some(format!("{} . {}", parts[2], parts[3]))) {
                out.push(format!("rewrite-set element {key} has no rewrite"));
            }
        }
        out
    }

    fn ends(&self) -> Vec<FlowFilter> {
        self.ends.lock().clone()
    }

    fn clear_ends(&self) {
        self.ends.lock().clear();
    }
}

impl NftExecutor for KernelModel {
    fn run_script(
        &self,
        script: &str,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        self.scripts.lock().push(script.to_string());
        let fail = {
            let mut left = self.failures_left.lock();
            let fail = *left > 0;
            *left = left.saturating_sub(1);
            fail
        } || *self.fail_all.lock()
            || {
                let mut patterns = self.fail_containing.lock();
                match patterns.iter().position(|p| script.contains(p.as_str())) {
                    Some(at) => {
                        patterns.remove(at);
                        true
                    }
                    None => false,
                }
            };
        let creates_table = script.contains("add table inet warren");
        let delay = if script.contains(" element ") {
            *self.delay.lock()
        } else {
            Duration::ZERO
        };
        let result = if fail {
            // nft names the failing statement's position on the first line
            // and echoes the statement after it, as here.
            Err(format!(
                "nft exited with exit status: 1: /dev/stdin:2:1-60: Error: Could not process rule: simulated\n{}",
                script.lines().last().unwrap_or_default()
            ))
        } else if !creates_table && !self.has_table() {
            Err("Error: Could not process rule: No such file or directory".to_string())
        } else {
            let mut state = self.elements.lock();
            let mut next = state.clone();
            match Self::apply(&mut next, script) {
                Ok(()) => {
                    let v = Self::coherence_violations(&next);
                    self.violations.lock().extend(v);
                    *state = next;
                    if creates_table {
                        *self.table.lock() = true;
                    }
                    Ok(())
                }
                Err(e) => Err(e),
            }
        };
        async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            result
        }
    }

    fn end_flows(
        &self,
        filter: &FlowFilter,
    ) -> impl std::future::Future<Output = Result<usize, String>> + Send {
        let fail = {
            let mut left = self.end_failures_left.lock();
            let fail = *left > 0;
            *left = left.saturating_sub(1);
            fail
        };
        if !fail {
            self.ends.lock().push(*filter);
        }
        async move {
            if fail {
                Err("conntrack: Operation failed: simulated".to_string())
            } else {
                Ok(1)
            }
        }
    }
}

async fn backend(kernel: &Arc<KernelModel>) -> NftablesBackend<KernelModel> {
    NftablesBackend::with_bidirectional(Arc::clone(kernel), None, mapping())
        .await
        .expect("setup")
}

fn assert_coherent(kernel: &KernelModel) {
    let v = kernel.violations.lock().clone();
    assert!(
        v.is_empty(),
        "a script left a mapping's elements out of step: {v:#?}"
    );
}

#[tokio::test]
async fn setup_installs_the_bidirectional_chains_and_scopes_the_dnat_atomically() {
    let kernel = KernelModel::new();
    let _b = backend(&kernel).await;
    let scripts = kernel.scripts();
    assert_eq!(
        scripts.len(),
        1,
        "one atomic setup script, got {scripts:#?}"
    );
    let s = &scripts[0];
    assert!(s.contains("delete table inet warren"));
    assert!(
        s.contains(&setup()),
        "the bidirectional setup rides the reset transaction"
    );
    assert!(
        s.contains("add rule inet warren prerouting_natpmp ip daddr 203.0.113.1 meta l4proto udp dnat ip to udp dport map @natpmp_udp_dnat"),
        "with the source rewrite on, the DNAT answers only on the mapping's public address: \
         unscoped, a session's packet to ANY internet host on a forwarded port number would \
         be DNATed to the port owner, got:\n{s}"
    );
}

// ------------------------------------------------- consent (per mapping) ---

#[tokio::test]
async fn a_udp_mapping_requested_from_its_own_socket_rewrites_that_socket() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from_at(
        from(ALICE, 40_001),
        Proto::Udp,
        40_001,
        60_001,
        LIFETIME,
        Instant::now(),
    )
    .await
    .expect("allocate");
    assert_eq!(
        kernel.scripts().last().map(String::as_str),
        Some(render_add_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC).as_str()),
        "the requester holds the socket it maps: that is its consent to leave from the mapping"
    );
    assert_coherent(&kernel);
}

#[tokio::test]
async fn a_mapping_requested_from_another_port_stays_inbound_only() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from_at(
        from(ALICE, 5_351),
        Proto::Udp,
        40_001,
        60_001,
        LIFETIME,
        Instant::now(),
    )
    .await
    .expect("allocate");
    assert_eq!(
        kernel.scripts().last().map(String::as_str),
        Some(
            render_add_inbound_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC)
                .as_str()
        ),
        "a socket that did not ask keeps its unlinkable random source"
    );
    assert!(!kernel.rewrites("udp", ALICE, 40_001));
    assert_coherent(&kernel);
}

#[tokio::test]
async fn a_tcp_mapping_stays_inbound_only_even_from_its_own_port() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from_at(
        from(ALICE, 40_001),
        Proto::Tcp,
        40_001,
        60_001,
        LIFETIME,
        Instant::now(),
    )
    .await
    .expect("allocate");
    assert!(
        !kernel.rewrites("tcp", ALICE, 40_001),
        "a NAT-PMP request travels over UDP, so it proves nothing about a TCP socket"
    );
    assert!(kernel.holds("natpmp_tcp_dnat", "60001"));
    assert_coherent(&kernel);
}

#[tokio::test]
async fn a_port_zero_mapping_stays_inbound_only() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let z = b
        .allocate_from_at(
            from(ALICE, 0),
            Proto::Udp,
            0,
            60_010,
            LIFETIME,
            Instant::now(),
        )
        .await
        .expect("port 0");
    assert!(kernel.holds("natpmp_udp_dnat", &z.external_port.to_string()));
    assert!(
        !kernel.rewrites("udp", ALICE, z.external_port),
        "a port-0 mapping names no socket of the requester"
    );
    assert_coherent(&kernel);
}

#[tokio::test]
async fn the_trait_allocate_without_a_requester_stays_inbound_only() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("allocate");
    b.allocate_at(ALICE, Proto::Udp, 40_002, 60_002, LIFETIME, Instant::now())
        .await
        .expect("allocate_at");
    assert!(!kernel.rewrites("udp", ALICE, 40_001));
    assert!(!kernel.rewrites("udp", ALICE, 40_002));
    assert_coherent(&kernel);
}

#[tokio::test]
async fn a_renewal_from_another_port_downgrades_in_one_transaction() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    b.allocate_from_at(
        from(ALICE, 40_001),
        Proto::Udp,
        40_001,
        60_001,
        LIFETIME,
        t0,
    )
    .await
    .expect("allocate");
    assert!(kernel.rewrites("udp", ALICE, 40_001));
    let before = kernel.scripts().len();
    b.allocate_from_at(from(ALICE, 5_351), Proto::Udp, 40_001, 60_001, LIFETIME, t0)
        .await
        .expect("renewal");
    let scripts = kernel.scripts();
    assert_eq!(scripts.len(), before + 1, "one transaction: {scripts:#?}");
    assert_eq!(
        scripts[before],
        format!(
            "{}{}",
            render_absent_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC),
            render_add_inbound_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC)
        )
    );
    assert!(
        !kernel.rewrites("udp", ALICE, 40_001),
        "the latest accepted request decides"
    );
    assert_coherent(&kernel);
}

#[tokio::test]
async fn a_renewal_from_the_mapped_port_upgrades_in_one_transaction() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    b.allocate_from_at(from(ALICE, 5_351), Proto::Udp, 40_001, 60_001, LIFETIME, t0)
        .await
        .expect("allocate");
    assert!(!kernel.rewrites("udp", ALICE, 40_001));
    let before = kernel.scripts().len();
    b.allocate_from_at(
        from(ALICE, 40_001),
        Proto::Udp,
        40_001,
        60_001,
        LIFETIME,
        t0,
    )
    .await
    .expect("renewal");
    let scripts = kernel.scripts();
    assert_eq!(scripts.len(), before + 1, "one transaction: {scripts:#?}");
    assert_eq!(
        scripts[before],
        format!(
            "{}{}",
            render_absent_inbound_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC),
            render_add_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC)
        )
    );
    assert!(kernel.rewrites("udp", ALICE, 40_001));
    assert_coherent(&kernel);
}

#[tokio::test]
async fn a_socket_forwarded_by_a_port_zero_mapping_may_also_hold_its_own() {
    // A port-0 mapping forwards E to the socket bound on E without rewriting
    // it, so a mapping that socket requests for itself takes the rewrite
    // alone and nothing is refused.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    let zero = b
        .allocate_from_at(from(ALICE, 0), Proto::Udp, 0, 60_001, LIFETIME, t0)
        .await
        .expect("port 0 mapping");
    let own = b
        .allocate_from_at(
            from(ALICE, zero.external_port),
            Proto::Udp,
            zero.external_port,
            60_002,
            LIFETIME,
            t0,
        )
        .await
        .expect("the socket's own mapping");
    assert_eq!(b.allocator().active_count(), 2);
    assert!(kernel.rewrites("udp", ALICE, zero.external_port));
    assert!(kernel.holds(
        "natpmp_udp_snat",
        &format!("{ALICE} . {}", zero.external_port)
    ));
    assert_eq!(
        kernel
            .elements()
            .get(&(
                "natpmp_udp_snat".to_string(),
                format!("{ALICE} . {}", zero.external_port)
            ))
            .cloned()
            .flatten(),
        Some(format!("{PUBLIC} . {}", own.external_port))
    );
    assert_coherent(&kernel);
}

// ------------------------------------------------------------ lifecycle ---

#[tokio::test]
async fn every_mapping_lifecycle_step_keeps_the_elements_coherent() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    let alice = from(ALICE, 40_001);

    // allocate, refresh on the same port, refresh onto another port
    let a1 = b
        .allocate_from_at(alice, Proto::Udp, 40_001, 60_001, LONG, t0)
        .await
        .expect("allocate");
    b.allocate_from_at(alice, Proto::Udp, 40_001, 60_001, LONG, t0)
        .await
        .expect("refresh");
    let a2 = b
        .allocate_from_at(alice, Proto::Udp, 40_001, 60_002, LONG, t0)
        .await
        .expect("refresh onto another port");
    assert_ne!(a1.external_port, a2.external_port);
    assert!(!kernel.holds("natpmp_udp_dnat", "60001"));
    let z = b
        .allocate_from_at(from(BOB, 0), Proto::Tcp, 0, 60_010, LIFETIME, t0)
        .await
        .expect("port 0");
    // expiry sweep: bob's lapses, a later allocate sweeps it
    b.allocate_from_at(
        from(BOB, 40_020),
        Proto::Udp,
        40_020,
        60_020,
        LIFETIME,
        t0 + Duration::from_secs(700),
    )
    .await
    .expect("sweeping allocate");
    assert!(
        !kernel
            .elements()
            .keys()
            .any(|(_, k)| k.contains(&format!("{BOB} . {}", z.external_port))),
        "an expired mapping's elements must all go"
    );
    // explicit release and client release
    b.release(&a2).await.expect("release");
    assert!(
        b.release_by_client(BOB, 40_020, Proto::Udp)
            .await
            .expect("client release")
    );
    assert!(kernel.elements().is_empty(), "{:?}", kernel.elements());
    assert!(!b.kernel_names_address(ALICE));
    assert!(!b.kernel_names_address(BOB));

    // restore reinstalls whole mappings, inbound only: the consent of the
    // request that made them did not survive the restart, and the next
    // renewal from the socket restores the rewrite
    let saved = vec![Allocation {
        external_port: 60_030,
        internal_ip: ALICE,
        internal_port: 40_030,
        proto: Proto::Udp,
        expires_at: Instant::now() + LIFETIME,
    }];
    assert_eq!(b.restore(saved).await.len(), 1);
    assert_eq!(kernel.elements().len(), 2);
    assert!(!kernel.rewrites("udp", ALICE, 40_030));
    b.allocate_from(from(ALICE, 40_030), Proto::Udp, 40_030, 60_030, LIFETIME)
        .await
        .expect("renewal after the restart");
    assert!(kernel.rewrites("udp", ALICE, 40_030));
    assert_coherent(&kernel);
}

#[tokio::test]
async fn a_refresh_rewrites_the_mapping_in_one_transaction() {
    // Deleting then re-adding in two `nft` calls opens a window where the
    // guard sees no live mapping and drops the flow's packets.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    let alice = from(ALICE, 40_001);
    b.allocate_from_at(alice, Proto::Udp, 40_001, 60_001, LIFETIME, t0)
        .await
        .expect("allocate");
    let before = kernel.scripts().len();
    b.allocate_from_at(alice, Proto::Udp, 40_001, 60_001, LIFETIME, t0)
        .await
        .expect("refresh");
    let scripts = kernel.scripts();
    assert_eq!(
        scripts.len(),
        before + 1,
        "a refresh is ONE script: {scripts:#?}"
    );
    let last = scripts.last().expect("refresh script");
    let absent = render_absent_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC);
    let add = render_add_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC);
    assert_eq!(*last, format!("{absent}{add}"));
    assert_coherent(&kernel);
}

#[tokio::test]
async fn a_failed_transaction_still_removes_the_mappings_it_evicted() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    let alice = from(ALICE, 40_001);
    b.allocate_from_at(alice, Proto::Udp, 40_001, 60_001, LIFETIME, t0)
        .await
        .expect("allocate");
    kernel.arm_failure();
    let moved = b
        .allocate_from_at(alice, Proto::Udp, 40_001, 60_002, LIFETIME, t0)
        .await;
    assert!(moved.is_err(), "the add failed, so the request fails");
    assert!(
        kernel.elements().is_empty(),
        "the evicted mapping left the allocator, so its elements must leave the kernel \
         even though the transaction that carried the add failed: {:?}",
        kernel.elements()
    );
    assert_eq!(b.allocator().active_count(), 0);
    assert!(!b.kernel_names_address(ALICE));
    assert_coherent(&kernel);
}

#[tokio::test]
async fn an_address_stays_named_while_an_evicted_mappings_elements_remain() {
    // The transaction fails, and so does every removal after it: the evicted
    // mapping's rewrite is still in the kernel, so its address must stay
    // claimed, or its next tenant would leave from the departed one's port.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    let alice = from(ALICE, 40_001);
    b.allocate_from_at(alice, Proto::Udp, 40_001, 60_001, LIFETIME, t0)
        .await
        .expect("allocate");
    kernel.arm_failures(3);
    b.allocate_from_at(alice, Proto::Udp, 40_001, 60_002, LIFETIME, t0)
        .await
        .expect_err("the transaction and its cleanups fail");
    assert_eq!(b.allocator().active_count(), 0, "no quota held");
    assert!(
        kernel.rewrites("udp", ALICE, 40_001),
        "the cleanup failed: {:?}",
        kernel.elements()
    );
    assert!(!b.allocator().names_address(ALICE));
    assert!(
        b.kernel_names_address(ALICE),
        "the address stays claimed while its elements are in the kernel"
    );

    b.sweep_expired_at(t0).await.expect("the sweep retries");
    assert!(kernel.elements().is_empty(), "{:?}", kernel.elements());
    assert!(!b.kernel_names_address(ALICE));
    assert_coherent(&kernel);
}

#[tokio::test]
async fn a_failed_install_frees_its_quota_whatever_the_kernel_holds() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    kernel.arm_failures(3);
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect_err("install and cleanup fail");
    assert_eq!(
        b.allocator().active_count(),
        0,
        "nothing may hold quota without its kernel elements"
    );
    assert!(
        b.kernel_names_address(ALICE),
        "the outcome of the lost add is unknown, so the address stays claimed"
    );
    b.sweep_expired().await.expect("sweep");
    assert!(!b.kernel_names_address(ALICE));
    assert!(kernel.elements().is_empty());
}

#[tokio::test]
async fn a_revoked_mapping_still_in_the_kernel_never_blocks_its_socket_from_mapping_again() {
    // An operator revoke takes the mapping out of the allocator and leaves its
    // kernel elements to the cleanup worker. A client renewing the same socket
    // in between used to clash on the rewrite key, get NetworkFailure, and
    // leave an allocation holding quota with no kernel elements.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let alice = from(ALICE, 40_001);
    let old = b
        .allocate_from(alice, Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("allocate");
    let taken = b.allocator().take_active_for_port(old.external_port);
    assert_eq!(taken, vec![old.clone()]);

    let new = b
        .allocate_from(alice, Proto::Udp, 40_001, 0, LIFETIME)
        .await
        .expect("the socket maps again while the revoke is still being torn down");
    assert_ne!(new.external_port, old.external_port);
    assert!(
        !kernel.holds("natpmp_udp_dnat", "60001"),
        "{:?}",
        kernel.elements()
    );
    assert_eq!(
        kernel
            .elements()
            .get(&("natpmp_udp_snat".to_string(), format!("{ALICE} . 40001")))
            .cloned()
            .flatten(),
        Some(format!("{PUBLIC} . {}", new.external_port))
    );

    // The cleanup worker's release of the revoked mapping arrives late.
    b.release(&old).await.expect("nothing left to remove");
    assert_eq!(b.allocator().snapshot_active(), vec![new.clone()]);
    assert!(
        kernel.rewrites("udp", ALICE, 40_001),
        "the new mapping is intact"
    );
    assert_eq!(kernel.elements().len(), 4);
    assert_coherent(&kernel);
}

#[tokio::test]
async fn a_late_release_of_a_revoked_mapping_spares_the_same_port_reclaimed() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let alice = from(ALICE, 40_001);
    let old = b
        .allocate_from(alice, Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("allocate");
    b.allocator().take_active_for_port(old.external_port);
    let reclaimed = b
        .allocate_from(alice, Proto::Udp, 40_001, 60_001, LONG)
        .await
        .expect("the owner reclaims its pinned port");
    b.release(&old).await.expect("release of the stale copy");
    assert_eq!(b.allocator().snapshot_active(), vec![reclaimed]);
    assert_eq!(kernel.elements().len(), 4, "{:?}", kernel.elements());
    assert_coherent(&kernel);
}

#[tokio::test]
async fn the_sweep_removes_an_expired_mapping_without_waiting_for_a_request() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    b.allocate_from_at(
        from(ALICE, 40_001),
        Proto::Udp,
        40_001,
        60_001,
        LIFETIME,
        t0,
    )
    .await
    .expect("allocate");
    b.allocate_from_at(from(BOB, 40_002), Proto::Udp, 40_002, 60_002, LONG, t0)
        .await
        .expect("allocate");
    b.sweep_expired_at(t0 + Duration::from_secs(60))
        .await
        .expect("nothing expired yet");
    assert_eq!(kernel.elements().len(), 8);

    b.sweep_expired_at(t0 + LIFETIME + Duration::from_secs(1))
        .await
        .expect("sweep");
    assert!(!kernel.rewrites("udp", ALICE, 40_001));
    assert!(!kernel.holds("natpmp_udp_dnat", "60001"));
    assert!(kernel.rewrites("udp", BOB, 40_002), "a live mapping stays");
    assert_eq!(b.allocator().active_count(), 1);
    assert!(!b.kernel_names_address(ALICE));
    assert_coherent(&kernel);
}

#[tokio::test]
async fn the_sweep_is_inert_without_the_feature() {
    let kernel = KernelModel::new();
    let b = NftablesBackend::new(Arc::clone(&kernel))
        .await
        .expect("setup");
    let t0 = Instant::now();
    b.allocate_at(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME, t0)
        .await
        .expect("allocate");
    let before = kernel.scripts().len();
    b.sweep_expired_at(t0 + LONG).await.expect("no-op");
    assert_eq!(
        kernel.scripts().len(),
        before,
        "no script without the feature"
    );
    assert_eq!(
        b.allocator().active_count(),
        1,
        "the option off keeps today's lazy sweep on the next request"
    );
    assert!(!b.kernel_names_address(ALICE));
}

#[tokio::test]
async fn a_failed_release_keeps_the_whole_mapping() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let a = b
        .allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("allocate");
    kernel.arm_failure();
    let err = b.release(&a).await.expect_err("the delete failed");
    assert_eq!(b.allocator().active_count(), 1);
    assert_eq!(kernel.elements().len(), 4);
    assert!(b.kernel_names_address(ALICE));
    assert_coherent(&kernel);
    let shown = err.to_string();
    assert!(
        !shown.contains("10.66") && !shown.contains("60001") && !shown.contains("40001"),
        "nft echoes the failing statement, which names the tunnel address bound to a \
         public port: only the reason may travel in an error, got {shown}"
    );
}

#[tokio::test]
async fn a_failed_mapping_transaction_reports_no_tunnel_address() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    kernel.arm_failure();
    let err = b
        .allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect_err("the transaction failed");
    assert!(!err.to_string().contains(&ALICE.to_string()), "{err}");
    assert!(!err.to_string().contains("60001"), "{err}");
}

#[tokio::test]
async fn liveness_refresh_restarts_the_gate_and_is_inert_without_the_feature() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    assert_eq!(b.bidirectional().map(|m| m.public_ip), Some(PUBLIC));
    b.refresh_liveness().await.expect("refresh");
    assert_eq!(
        kernel.scripts().last().map(String::as_str),
        Some(render_liveness_refresh("warren", Duration::from_secs(45)).as_str())
    );

    let plain_kernel = KernelModel::new();
    let plain = NftablesBackend::new(Arc::clone(&plain_kernel))
        .await
        .expect("setup");
    assert!(plain.bidirectional().is_none());
    plain.refresh_liveness().await.expect("no-op");
    assert_eq!(plain_kernel.scripts().len(), 1, "only the setup ran");
}

#[tokio::test]
async fn without_the_feature_no_rewrite_element_is_ever_installed() {
    let kernel = KernelModel::new();
    let b = NftablesBackend::new(Arc::clone(&kernel))
        .await
        .expect("setup");
    let a = b
        .allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("allocate");
    b.release(&a).await.expect("release");
    for s in kernel.scripts() {
        assert!(
            !s.contains("_snat") && !s.contains("_live") && !s.contains("natpmp_alive"),
            "feature off must emit exactly today's scripts, got:\n{s}"
        );
    }
}

// --------------------------------------------- a table lost under the daemon ---

#[tokio::test]
async fn a_table_flushed_under_the_daemon_is_rebuilt_from_its_recorded_state_on_the_next_request() {
    // An nftables reload flushes the daemon's table. Every later request used
    // to record a mapping, fail its transaction and its cleanup, and pin its
    // requester's address until a restart.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("alice");
    b.allocate_from(from(ALICE, 5_351), Proto::Udp, 40_002, 60_002, LIFETIME)
        .await
        .expect("alice, inbound only");
    kernel.flush_ruleset();

    b.allocate_from(from(BOB, 40_003), Proto::Udp, 40_003, 60_003, LIFETIME)
        .await
        .expect("served once the table is rebuilt");
    assert!(kernel.has_table());
    assert!(
        kernel.rewrites("udp", ALICE, 40_001),
        "a consenting mapping comes back with its rewrite"
    );
    assert!(
        !kernel.rewrites("udp", ALICE, 40_002),
        "an inbound-only one without"
    );
    assert!(kernel.holds("natpmp_udp_dnat", "60002"));
    assert!(kernel.rewrites("udp", BOB, 40_003));
    assert_eq!(kernel.elements().len(), 10);
    assert_eq!(b.allocator().active_count(), 3);
    assert_coherent(&kernel);
}

#[tokio::test]
async fn the_sweep_rebuilds_a_flushed_table_and_forgets_what_the_flush_removed() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    b.allocate_from_at(
        from(ALICE, 40_001),
        Proto::Udp,
        40_001,
        60_001,
        LIFETIME,
        t0,
    )
    .await
    .expect("alice");
    // A removal that failed leaves Bob's address named.
    b.allocate_from_at(from(BOB, 40_002), Proto::Udp, 40_002, 60_002, LIFETIME, t0)
        .await
        .expect("bob");
    b.allocator().take_active_for_port(60_002);
    assert!(b.kernel_names_address(BOB));
    kernel.flush_ruleset();

    b.sweep_expired_at(t0).await.expect("the sweep recovers");
    assert!(kernel.has_table());
    assert!(kernel.rewrites("udp", ALICE, 40_001));
    assert!(
        !b.kernel_names_address(BOB),
        "the flush removed Bob's elements, so his address is free"
    );
    assert_eq!(kernel.elements().len(), 4);
}

#[tokio::test]
async fn the_port_fail_guard_set_survives_a_rebuild() {
    let kernel = KernelModel::new();
    let b = NftablesBackend::with_bidirectional(
        Arc::clone(&kernel),
        Some(warrenguard_natpmp_server::nftables::PortFailGuard::new(
            "10.66.0.0/16",
        )),
        mapping(),
    )
    .await
    .expect("setup");
    let real = Ipv4Addr::new(198, 51, 100, 7);
    b.sync_portfail_guard_ips(&[real]).await.expect("guard set");
    kernel.flush_ruleset();
    b.sweep_expired().await.expect("the sweep recovers");
    let rebuild = kernel
        .scripts()
        .into_iter()
        .rev()
        .find(|s| s.contains("delete table"));
    assert!(
        rebuild.is_some_and(|s| s.contains(&format!(
            "add element inet warren warren_client_real_ips {{ {real} }}"
        ))),
        "a maintainer that skips unchanged syncs would otherwise leave the guard empty"
    );
}

#[tokio::test]
async fn unconfirmed_removals_are_capped() {
    // With nft failing every script, each request would record a mapping it
    // could neither confirm nor remove; past the cap a request is refused
    // without recording anything, so no further address is pinned.
    use warrenguard_natpmp_server::nftables::MAX_UNCONFIRMED_REMOVALS;
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    *kernel.fail_all.lock() = true;
    let client = |i: usize| Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 66, 1, 0)) + i as u32);
    for i in 0..MAX_UNCONFIRMED_REMOVALS + 3 {
        let _ = b
            .allocate_from(from(client(i), 40_001), Proto::Udp, 40_001, 0, LIFETIME)
            .await;
    }
    let named = (0..MAX_UNCONFIRMED_REMOVALS + 3)
        .filter(|i| b.kernel_names_address(client(*i)))
        .count();
    assert_eq!(named, MAX_UNCONFIRMED_REMOVALS);
    assert!(!b.kernel_names_address(client(MAX_UNCONFIRMED_REMOVALS + 2)));
    assert_eq!(b.allocator().active_count(), 0);
}

#[tokio::test]
async fn the_sweep_lets_requests_through_between_individual_removals() {
    let kernel = KernelModel::new();
    let b = Arc::new(backend(&kernel).await);
    let carol = Ipv4Addr::new(10, 66, 0, 77);
    // Three removals that failed: their records wait for the sweep.
    for (i, ip) in [ALICE, BOB, carol].into_iter().enumerate() {
        let port = 60_001 + i as u16;
        b.allocate_from(from(ip, 40_001), Proto::Udp, 40_001, port, LIFETIME)
            .await
            .expect("mapping");
        b.allocator().take_active_for_port(port);
    }
    // The batch removal fails, so the sweep removes them one by one, slowly.
    kernel
        .fail_containing
        .lock()
        .push(format!("{carol} . 40001 . "));
    *kernel.delay.lock() = Duration::from_millis(150);
    let sweeping = Arc::clone(&b);
    let sweep = tokio::spawn(async move { sweeping.sweep_expired().await });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let started = std::time::Instant::now();
    b.allocate_from(
        from(Ipv4Addr::new(10, 66, 0, 88), 40_009),
        Proto::Udp,
        40_009,
        0,
        LIFETIME,
    )
    .await
    .expect("a request during the sweep");
    assert!(
        started.elapsed() < Duration::from_millis(400),
        "the request waited {:?}: the sweep holds the lock for one nft call at a time",
        started.elapsed()
    );
    assert!(!sweep.is_finished(), "the sweep was still working");
    sweep.await.expect("join").expect("sweep");
    assert!(!b.kernel_names_address(ALICE) && !b.kernel_names_address(carol));
}

// ------------------------------------------- releases across a lost table ---

#[tokio::test]
async fn a_mapping_its_client_deleted_while_the_table_was_gone_never_comes_back() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("alice");
    kernel.flush_ruleset();

    assert!(
        b.release_by_client(ALICE, 40_001, Proto::Udp)
            .await
            .expect("the delete succeeds: the flush already removed the elements")
    );
    assert_eq!(b.allocator().active_count(), 0);
    b.sweep_expired().await.expect("sweep");
    assert!(kernel.has_table());
    assert!(
        kernel.elements().is_empty(),
        "a rebuild must not reinstall a mapping the client deleted: {:?}",
        kernel.elements()
    );
    assert!(!b.kernel_names_address(ALICE));
}

#[tokio::test]
async fn a_timed_out_grant_rolled_back_while_the_table_was_gone_never_comes_back() {
    // The server's rollback of a grant whose answer timed out goes through
    // `release` with the very allocation it was handed.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let granted = b
        .allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("granted, but the client never hears it");
    kernel.flush_ruleset();

    b.release(&granted).await.expect("rolled back");
    assert_eq!(b.allocator().active_count(), 0);
    b.sweep_expired().await.expect("sweep");
    assert!(
        kernel.elements().is_empty(),
        "a mapping the client never received must not be restored: {:?}",
        kernel.elements()
    );
}

#[tokio::test]
async fn a_grant_the_cap_refuses_is_never_installed_by_a_rebuild() {
    use warrenguard_natpmp_server::nftables::MAX_UNCONFIRMED_REMOVALS;
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    // Carol holds a consenting mapping on 60001.
    let carol = Ipv4Addr::new(10, 66, 0, 77);
    b.allocate_from(from(carol, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("carol");
    // nft stops applying anything long enough to fill the cap.
    *kernel.fail_all.lock() = true;
    let client = |i: usize| Ipv4Addr::from(u32::from(Ipv4Addr::new(10, 66, 1, 0)) + i as u32);
    for i in 0..MAX_UNCONFIRMED_REMOVALS {
        let _ = b
            .allocate_from(from(client(i), 40_001), Proto::Udp, 40_001, 0, LIFETIME)
            .await;
    }
    *kernel.fail_all.lock() = false;
    kernel.flush_ruleset();

    // Carol renews from another port: an inbound-only grant on the same key
    // as her consenting record, which the cap refuses.
    b.allocate_from(from(carol, 5_351), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect_err("refused by the cap");
    assert!(
        !kernel.holds("natpmp_udp_dnat", "60001"),
        "a refused grant must not be installed: {:?}",
        kernel.elements()
    );
    assert!(
        !kernel.rewrites("udp", carol, 40_001),
        "least of all with the rewrite of a stale record"
    );
    b.sweep_expired().await.expect("sweep");
    assert!(kernel.elements().is_empty(), "{:?}", kernel.elements());
}

#[tokio::test]
async fn a_rebuild_gives_the_rewrite_only_to_the_exact_grant_that_consented() {
    // Alice's consenting mapping leaves the allocator; an allocation on the
    // same key that no consenting request made takes the slot. A rebuild
    // must not hand it the departed grant's rewrite.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let old = b
        .allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("consenting");
    b.allocator().take_active_for_port(60_001);
    let same_key = Allocation {
        expires_at: old.expires_at + Duration::from_secs(1),
        ..old.clone()
    };
    assert_eq!(b.allocator().restore(vec![same_key]).len(), 1);
    kernel.flush_ruleset();

    b.allocate_from(from(BOB, 40_002), Proto::Udp, 40_002, 60_002, LIFETIME)
        .await
        .expect("the request that finds the table gone");
    assert!(kernel.holds("natpmp_udp_dnat", "60001"));
    assert!(
        !kernel.rewrites("udp", ALICE, 40_001),
        "the rewrite belongs to the grant that consented, not to its slot"
    );
}

// ---------------------------------------- the kernel's existing translations ---

fn sock(ip: Ipv4Addr, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(ip, port)
}

fn rewritten(ip: Ipv4Addr, port: u16, ext: u16) -> FlowFilter {
    FlowFilter::From {
        proto: Proto::Udp,
        addr: ip,
        port: Some(port),
        via: Some(sock(PUBLIC, ext)),
    }
}

fn socket_flows(ip: Ipv4Addr, port: u16) -> FlowFilter {
    FlowFilter::From {
        proto: Proto::Udp,
        addr: ip,
        port: Some(port),
        via: None,
    }
}

fn forwarded(ip: Ipv4Addr, port: u16, ext: u16) -> FlowFilter {
    FlowFilter::To {
        proto: Proto::Udp,
        addr: ip,
        port: Some(port),
        public: Some(PUBLIC),
        ext: Some(ext),
    }
}

#[tokio::test]
async fn a_restart_ends_every_flow_a_previous_daemon_marked() {
    // Conntrack outlives the process: a flow the previous daemon rewrote or
    // hairpinned keeps its translation into the next one, option on or off.
    for bidirectional in [true, false] {
        let kernel = KernelModel::new();
        if bidirectional {
            backend(&kernel).await;
        } else {
            NftablesBackend::new(Arc::clone(&kernel))
                .await
                .expect("setup");
        }
        let ends = kernel.ends();
        for mark in [CT_MARK_MAPPED_SNAT, CT_MARK_MAPPED_DNAT, CT_MARK_HAIRPIN] {
            assert!(
                ends.contains(&FlowFilter::Marked(mark)),
                "{mark:#x}: {ends:?}"
            );
        }
    }
}

#[tokio::test]
async fn consent_withdrawn_ends_the_flows_its_rewrite_translated_and_nothing_else() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("consenting");
    kernel.clear_ends();
    b.allocate_from(from(ALICE, 5_351), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("renewed without consent");
    assert_eq!(
        kernel.ends(),
        vec![rewritten(ALICE, 40_001, 60_001)],
        "the socket's flows still leaving from the public port end; its forwarded flows \
         keep arriving, the forward did not change"
    );
}

#[tokio::test]
async fn consent_given_ends_the_socket_s_flows_so_they_take_the_mapping() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 5_351), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("plain");
    kernel.clear_ends();
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("now consenting");
    assert_eq!(kernel.ends(), vec![socket_flows(ALICE, 40_001)]);
}

#[tokio::test]
async fn a_new_public_port_ends_the_old_port_s_flows_both_ways() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("first port");
    kernel.clear_ends();
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_002, LIFETIME)
        .await
        .expect("moved");
    let ends = kernel.ends();
    assert!(ends.contains(&forwarded(ALICE, 40_001, 60_001)), "{ends:?}");
    assert!(
        ends.contains(&socket_flows(ALICE, 40_001)),
        "the socket's outbound flows, those on the old port included, take the new one: {ends:?}"
    );
}

#[tokio::test]
async fn a_renewal_that_changes_nothing_ends_nothing() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    for _ in 0..3 {
        b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
            .await
            .expect("renewal");
    }
    let after_first: Vec<FlowFilter> = kernel
        .ends()
        .into_iter()
        .filter(|f| !matches!(f, FlowFilter::Marked(_)))
        .collect();
    assert_eq!(
        after_first,
        vec![socket_flows(ALICE, 40_001)],
        "only the creation ends flows"
    );
}

#[tokio::test]
async fn a_release_ends_the_forward_and_the_rewrite() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("consenting");
    b.allocate_from(from(BOB, 5_351), Proto::Udp, 40_002, 60_002, LIFETIME)
        .await
        .expect("plain");
    kernel.clear_ends();
    assert!(
        b.release_by_client(ALICE, 40_001, Proto::Udp)
            .await
            .expect("delete")
    );
    assert_eq!(
        kernel.ends(),
        vec![
            forwarded(ALICE, 40_001, 60_001),
            rewritten(ALICE, 40_001, 60_001)
        ]
    );
    kernel.clear_ends();
    assert!(
        b.release_by_client(BOB, 40_002, Proto::Udp)
            .await
            .expect("delete")
    );
    assert_eq!(kernel.ends(), vec![forwarded(BOB, 40_002, 60_002)]);
}

#[tokio::test]
async fn an_expired_or_reaped_mapping_ends_its_flows() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    b.allocate_from_at(
        from(ALICE, 40_001),
        Proto::Udp,
        40_001,
        60_001,
        LIFETIME,
        t0,
    )
    .await
    .expect("mapping");
    let reaped = b
        .allocate_from_at(from(BOB, 40_002), Proto::Udp, 40_002, 60_002, LONG, t0)
        .await
        .expect("mapping");
    kernel.clear_ends();
    b.sweep_expired_at(t0 + LIFETIME + Duration::from_secs(1))
        .await
        .expect("sweep");
    assert!(kernel.ends().contains(&forwarded(ALICE, 40_001, 60_001)));
    assert!(kernel.ends().contains(&rewritten(ALICE, 40_001, 60_001)));
    kernel.clear_ends();
    b.allocator().take_active_for_port(reaped.external_port);
    b.release(&reaped)
        .await
        .expect("the cleanup worker's release");
    assert!(kernel.ends().contains(&forwarded(BOB, 40_002, 60_002)));
}

#[tokio::test]
async fn without_the_feature_a_released_forward_ends_its_flows() {
    // An inbound flow opened through a forwarded port kept arriving after the
    // port was deleted, and kept arriving at whoever held the address next.
    let kernel = KernelModel::new();
    let b = NftablesBackend::new(Arc::clone(&kernel))
        .await
        .expect("setup");
    b.allocate(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("mapping");
    kernel.clear_ends();
    assert!(
        b.release_by_client(ALICE, 40_001, Proto::Udp)
            .await
            .expect("delete")
    );
    assert_eq!(
        kernel.ends(),
        vec![FlowFilter::To {
            proto: Proto::Udp,
            addr: ALICE,
            port: Some(40_001),
            public: None,
            ext: Some(60_001),
        }]
    );
}

#[tokio::test]
async fn a_failed_end_waits_keeps_its_address_named_and_is_retried() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("consenting");
    kernel.clear_ends();
    *kernel.end_failures_left.lock() = 2;
    assert!(
        b.release_by_client(ALICE, 40_001, Proto::Udp)
            .await
            .expect("the delete stands")
    );
    assert!(kernel.ends().is_empty(), "both ends failed");
    assert!(
        b.kernel_names_address(ALICE),
        "while its translations may live, the address is not handed to another session"
    );
    b.sweep_expired().await.expect("the sweep retries");
    assert_eq!(
        kernel.ends(),
        vec![
            forwarded(ALICE, 40_001, 60_001),
            rewritten(ALICE, 40_001, 60_001)
        ]
    );
    assert!(!b.kernel_names_address(ALICE));
}

#[tokio::test]
async fn a_client_changing_its_mappings_in_a_loop_cannot_exceed_the_deletion_budget() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    for i in 0..60u16 {
        let source = if i % 2 == 0 { 40_001 } else { 5_351 };
        b.allocate_from(from(ALICE, source), Proto::Udp, 40_001, 60_001, LIFETIME)
            .await
            .expect("renewal flipping consent");
    }
    let ran = kernel.ends().len();
    assert!(
        ran <= FLOW_END_BURST as usize + 1,
        "{ran} deletions ran in a loop of consent flips: the budget paces them"
    );
    assert!(
        b.kernel_names_address(ALICE),
        "what could not run yet waits, and keeps the address claimed"
    );
}

#[test]
fn the_rewrite_set_holds_consenting_mappings_and_the_guard_checks_it() {
    let s = setup();
    assert!(s.contains(
        "add set inet warren natpmp_udp_rewrite { type ipv4_addr . inet_service . ipv4_addr . inet_service ; }"
    ));
    let rules = rule_lines(&s);
    assert!(rules.contains(&format!(
        "add rule inet warren natpmp_mapping_guard ct mark and {m:#010x} == {m:#010x} meta l4proto udp ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst != @natpmp_udp_rewrite drop",
        m = CT_MARK_MAPPED_SNAT
    ).as_str()), "a flow rewritten for a consent since withdrawn is dropped even when its forward stays");
    assert!(rules.contains(&format!(
        "add rule inet warren natpmp_mark_snat ct state new ct status snat meta l4proto udp ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst @natpmp_udp_rewrite ct mark set ct mark or {CT_MARK_MAPPED_SNAT:#010x}"
    ).as_str()), "only a flow the rewrite translated is marked as rewritten");
}

#[test]
fn a_lapsed_gate_stops_the_flows_it_opened() {
    let rules = setup();
    let lapse = format!(
        "add rule inet warren natpmp_mapping_guard ct mark and {m:#010x} != 0x00000000 meta l4proto != @natpmp_alive drop",
        m = CT_MARK_MAPPED_SNAT | CT_MARK_HAIRPIN
    );
    assert!(
        rule_lines(&rules).contains(&lapse.as_str()),
        "a dead daemon cannot end flows, so the rewritten and hairpin ones stop at the guard: {rules}"
    );
}

#[tokio::test]
async fn without_the_feature_a_forward_moved_to_another_port_ends_the_old_port_s_flows() {
    let kernel = KernelModel::new();
    let b = NftablesBackend::new(Arc::clone(&kernel))
        .await
        .expect("setup");
    b.allocate(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("first port");
    b.allocate(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("renewal on the same port");
    kernel.clear_ends();
    b.allocate(ALICE, Proto::Udp, 40_001, 60_002, LIFETIME)
        .await
        .expect("moved");
    assert_eq!(
        kernel.ends(),
        vec![FlowFilter::To {
            proto: Proto::Udp,
            addr: ALICE,
            port: Some(40_001),
            public: None,
            ext: Some(60_001),
        }],
        "the old port stops delivering; the renewal before ended nothing"
    );
}
