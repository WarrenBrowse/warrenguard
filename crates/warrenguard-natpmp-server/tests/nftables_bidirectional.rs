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
use warrenguard_natpmp_server::flows::FlowFilter;
use warrenguard_natpmp_server::nftables::{
    BidirectionalMapping, CT_MARK_HAIRPIN, CT_MARK_MAPPED_DNAT, CT_MARK_MAPPED_SNAT,
    DEAD_FLOW_TABLE, HAIRPIN_SOURCE_PORT_MAX, HAIRPIN_SOURCE_PORT_MIN, NftExecutor,
    NftablesBackend, render_absent_inbound_mapping, render_absent_mapping,
    render_add_inbound_mapping, render_add_mapping, render_bidirectional_setup,
    render_delete_mapping, render_liveness_refresh,
};
use warrenguard_natpmp_server::{Allocation, NatPmpError, PortForwardingBackend, Proto};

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
            "add rule inet warren natpmp_mark_dnat meta l4proto {proto} ct reply ip saddr . ct reply proto-src . ct original proto-dst @natpmp_{proto}_live ct mark set ct mark or {CT_MARK_MAPPED_DNAT:#010x}"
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
            "add rule inet warren natpmp_mapping_guard ct mark and {m:#010x} == {m:#010x} meta l4proto {proto} ct reply ip saddr . ct reply proto-src . ct original proto-dst != @natpmp_{proto}_live drop",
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
         add element inet warren natpmp_udp_live { 10.66.0.42 . 40001 . 60001 }\n\
         add element inet warren natpmp_udp_rewrite { 10.66.0.42 . 40001 . 203.0.113.1 . 60001 }\n"
    );
}

#[test]
fn an_inbound_mapping_installs_no_rewrite() {
    assert_eq!(
        render_add_inbound_mapping("warren", Proto::Tcp, 60_001, ALICE, 40_001),
        "add element inet warren natpmp_tcp_dnat { 60001 : 10.66.0.42 . 40001 }\n\
         add element inet warren natpmp_tcp_live { 10.66.0.42 . 40001 . 60001 }\n"
    );
}

#[test]
fn delete_mapping_removes_its_four_elements_together() {
    assert_eq!(
        render_delete_mapping("warren", Proto::Tcp, 60_001, ALICE, 40_001, PUBLIC),
        "delete element inet warren natpmp_tcp_dnat { 60001 }\n\
         delete element inet warren natpmp_tcp_snat { 10.66.0.42 . 40001 }\n\
         delete element inet warren natpmp_tcp_live { 10.66.0.42 . 40001 . 60001 }\n\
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
        &render_add_inbound_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001),
    )
    .expect("install inbound");
    KernelModel::apply(
        &mut inbound,
        &render_absent_inbound_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001),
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
    /// Every flow deletion fails.
    end_fail_all: Mutex<bool>,
    /// Each flow deletion takes this long, as a walk of a full table does.
    end_delay: Mutex<Duration>,
    /// The next flow deletions panic in the worker that runs them.
    end_panics_left: Mutex<usize>,
    /// `conntrack --version` fails at start.
    tool_missing: Mutex<bool>,
    /// Every `nft` script as it ran and every flow deletion, interleaved in
    /// the order they happened.
    events: Arc<Mutex<Vec<Event>>>,
}

/// One entry of [`KernelModel::events`].
#[derive(Debug, Clone)]
enum Event {
    /// A script finished; whether it applied.
    Nft(String, bool),
    /// A flow deletion was asked for.
    End(FlowFilter),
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

    /// An element written behind the daemon's back (a lost result, an
    /// operator's `nft`, a defect): the kernel holds it, no record names it.
    fn plant(&self, set: &str, key: &str, value: Option<&str>) {
        self.elements.lock().insert(
            (set.to_string(), key.to_string()),
            value.map(str::to_string),
        );
    }

    /// Every element naming `ip`, in any family.
    fn naming(&self, ip: Ipv4Addr) -> Vec<(String, String)> {
        let ip = ip.to_string();
        self.elements
            .lock()
            .iter()
            .filter(|((_, key), value)| {
                key.split(" . ").any(|p| p == ip)
                    || value
                        .as_deref()
                        .is_some_and(|v| v.split(" . ").any(|p| p == ip))
            })
            .map(|(k, _)| k.clone())
            .collect()
    }

    /// The daemon's scripts, without the flow worker's dead-flow guard.
    fn scripts(&self) -> Vec<String> {
        self.scripts
            .lock()
            .iter()
            .filter(|s| !s.contains(DEAD_FLOW_TABLE))
            .cloned()
            .collect()
    }

    /// How many times the flow worker installed its dead-flow guard.
    fn guard_installs(&self) -> usize {
        self.scripts
            .lock()
            .iter()
            .filter(|s| s.contains(DEAD_FLOW_TABLE))
            .count()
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
            if let Some(rest) = line
                .strip_prefix("flush map inet warren ")
                .or_else(|| line.strip_prefix("flush set inet warren "))
            {
                let name = rest.trim();
                state.retain(|(set, _), _| set != name);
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
                    (format!("{proto}_live"), format!("{ip} . {port} . {key}")),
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

    fn events_handle(&self) -> &Arc<Mutex<Vec<Event>>> {
        &self.events
    }

    fn events(&self) -> Vec<Event> {
        self.events.lock().clone()
    }

    fn ends(&self) -> Vec<FlowFilter> {
        self.ends.lock().clone()
    }

    fn clear_ends(&self) {
        self.ends.lock().clear();
    }
}

impl NftExecutor for KernelModel {
    fn flow_tool_available(&self) -> impl std::future::Future<Output = bool> + Send {
        let available = !*self.tool_missing.lock();
        async move { available }
    }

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
        // The dead-flow guard is a table of the flow worker's own: it neither
        // creates the daemon's table nor needs it.
        let guard = script.contains(DEAD_FLOW_TABLE);
        let creates_table = !guard && script.contains("add table inet warren");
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
        } else if guard {
            Ok(())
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
        let events = Arc::clone(self.events_handle());
        let logged = script.to_string();
        async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            events.lock().push(Event::Nft(logged, result.is_ok()));
            result
        }
    }

    fn end_flows(
        &self,
        filter: &FlowFilter,
    ) -> impl std::future::Future<Output = Result<usize, NatPmpError>> + Send {
        let fail = {
            let mut left = self.end_failures_left.lock();
            let fail = *left > 0;
            *left = left.saturating_sub(1);
            fail
        } || *self.end_fail_all.lock();
        {
            let mut panics = self.end_panics_left.lock();
            if *panics > 0 {
                *panics -= 1;
                drop(panics);
                panic!("simulated defect in the flow worker");
            }
        }
        self.events_handle().lock().push(Event::End(*filter));
        if !fail {
            self.ends.lock().push(*filter);
        }
        let end_delay = *self.end_delay.lock();
        async move {
            if !end_delay.is_zero() {
                tokio::time::sleep(end_delay).await;
            }
            if fail {
                Err(NatPmpError::Backend(
                    "conntrack: Operation failed: simulated".to_string(),
                ))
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

/// Waits until the backend's flow worker has nothing left to run.
async fn settled(b: &NftablesBackend<KernelModel>, _kernel: &KernelModel) {
    assert!(
        b.flow_ends_settled(Duration::from_secs(600)).await,
        "the flow deletions settle"
    );
}

/// Waits until the worker is parked: nothing queued, and past the pause it
/// takes after a call. A deletion queued from now on runs at once.
async fn idle(b: &NftablesBackend<KernelModel>, kernel: &KernelModel) {
    settled(b, kernel).await;
    tokio::time::sleep(
        warrenguard_natpmp_server::flows::FLOW_END_SPACING + Duration::from_millis(50),
    )
    .await;
}

/// The flow deletions run so far, once the worker settled.
async fn ends_after(b: &NftablesBackend<KernelModel>, kernel: &KernelModel) -> Vec<FlowFilter> {
    settled(b, kernel).await;
    kernel.ends()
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
        Some(render_add_inbound_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001).as_str()),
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
            render_add_inbound_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001)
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
            render_absent_inbound_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001),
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
    settled(&b, &kernel).await;
    assert!(!b.kernel_names_address(ALICE));
    settled(&b, &kernel).await;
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
    settled(&b, &kernel).await;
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
    settled(&b, &kernel).await;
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
    settled(&b, &kernel).await;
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
    settled(&b, &kernel).await;
    assert!(!b.kernel_names_address(ALICE));
    assert_coherent(&kernel);
}

#[tokio::test]
async fn without_the_feature_the_sweep_expires_a_forward_too() {
    // The forward guard and the deletions run in both modes, so does the
    // sweep: an expired forward stops at the next pass, not at the next
    // request of whoever comes.
    let kernel = KernelModel::new();
    let b = NftablesBackend::new(Arc::clone(&kernel))
        .await
        .expect("setup");
    settled(&b, &kernel).await;
    kernel.clear_ends();
    let t0 = Instant::now();
    b.allocate_at(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME, t0)
        .await
        .expect("allocate");
    b.sweep_expired_at(t0 + LONG).await.expect("sweep");
    assert_eq!(b.allocator().active_count(), 0);
    assert!(
        kernel.naming(ALICE).is_empty(),
        "{:?}",
        kernel.naming(ALICE)
    );
    assert!(
        ends_after(&b, &kernel).await.is_empty(),
        "the expired forward's flows are kept: the guard drops them, and their entries \
         keep the public port from another key while their peers send"
    );
    settled(&b, &kernel).await;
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
            !s.contains("_snat") && !s.contains("_rewrite") && !s.contains("natpmp_alive"),
            "feature off never rewrites a source, got:\n{s}"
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
    settled(&b, &kernel).await;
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
    settled(&b, &kernel).await;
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
    // The resync and the batch removal fail, so the sweep removes them one
    // by one, slowly.
    kernel.fail_containing.lock().push("flush map".into());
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
    settled(&b, &kernel).await;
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
    settled(&b, &kernel).await;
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
        port,
        via: Some(sock(PUBLIC, ext)),
    }
}

fn socket_flows(ip: Ipv4Addr, port: u16) -> FlowFilter {
    FlowFilter::From {
        proto: Proto::Udp,
        addr: ip,
        port,
        via: None,
    }
}

#[tokio::test]
async fn a_restart_deletes_no_flow_a_previous_daemon_marked() {
    // Conntrack outlives the process: a flow the previous daemon rewrote,
    // forwarded or hairpinned keeps its translation into the next one, and
    // its remote may keep sending. Deleting it would free its public port to
    // another key; the empty sets of the new table make the guard drop it,
    // option on or off, and the dead-flow guard is in place for the
    // deployer's start-up marking.
    for bidirectional in [true, false] {
        let kernel = KernelModel::new();
        let b = if bidirectional {
            backend(&kernel).await
        } else {
            NftablesBackend::new(Arc::clone(&kernel))
                .await
                .expect("setup")
        };
        assert!(
            ends_after(&b, &kernel).await.is_empty(),
            "bidirectional {bidirectional}: nothing deleted at start"
        );
        assert_eq!(
            kernel.guard_installs(),
            1,
            "bidirectional {bidirectional}: the dead-flow guard installed at start"
        );
    }
}

#[tokio::test]
async fn consent_withdrawn_ends_the_flows_its_rewrite_translated_and_nothing_else() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("consenting");
    settled(&b, &kernel).await;
    kernel.clear_ends();
    b.allocate_from(from(ALICE, 5_351), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("renewed without consent");
    assert_eq!(
        ends_after(&b, &kernel).await,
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
    settled(&b, &kernel).await;
    kernel.clear_ends();
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("now consenting");
    assert_eq!(
        ends_after(&b, &kernel).await,
        vec![socket_flows(ALICE, 40_001)]
    );
}

#[tokio::test]
async fn a_new_public_port_deletes_the_socket_s_flows_and_keeps_the_old_port_s_forwarded_ones() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("first port");
    settled(&b, &kernel).await;
    kernel.clear_ends();
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_002, LIFETIME)
        .await
        .expect("moved");
    assert_eq!(
        ends_after(&b, &kernel).await,
        vec![socket_flows(ALICE, 40_001)],
        "the socket's outbound flows, those on the old port included, take the new one; \
         the old port's forwarded flows stay under the guard"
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
    let after_first: Vec<FlowFilter> = ends_after(&b, &kernel).await;
    assert_eq!(
        after_first,
        vec![socket_flows(ALICE, 40_001)],
        "only the creation ends flows"
    );
}

#[tokio::test]
async fn a_client_release_deletes_the_rewritten_flows_and_keeps_the_forwarded_ones() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("consenting");
    b.allocate_from(from(BOB, 5_351), Proto::Udp, 40_002, 60_002, LIFETIME)
        .await
        .expect("plain");
    settled(&b, &kernel).await;
    kernel.clear_ends();
    assert!(
        b.release_by_client(ALICE, 40_001, Proto::Udp)
            .await
            .expect("delete")
    );
    assert_eq!(
        ends_after(&b, &kernel).await,
        vec![rewritten(ALICE, 40_001, 60_001)],
        "the socket goes back to the masquerade; its forwarded flows stay under the guard"
    );
    settled(&b, &kernel).await;
    kernel.clear_ends();
    assert!(
        b.release_by_client(BOB, 40_002, Proto::Udp)
            .await
            .expect("delete")
    );
    assert!(
        ends_after(&b, &kernel).await.is_empty(),
        "an inbound forward's flows are kept"
    );
}

#[tokio::test]
async fn an_expired_or_reaped_mapping_deletes_nothing() {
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
    settled(&b, &kernel).await;
    kernel.clear_ends();
    b.sweep_expired_at(t0 + LIFETIME + Duration::from_secs(1))
        .await
        .expect("sweep");
    assert!(
        ends_after(&b, &kernel).await.is_empty(),
        "an expiry is the exit's removal: its forwarded and rewritten flows stay under the guard"
    );
    assert!(
        kernel.naming(ALICE).is_empty(),
        "{:?}",
        kernel.naming(ALICE)
    );
    settled(&b, &kernel).await;
    b.allocator().take_active_for_port(reaped.external_port);
    b.release(&reaped)
        .await
        .expect("the cleanup worker's release");
    assert!(
        ends_after(&b, &kernel).await.is_empty(),
        "nor does the reaper's"
    );
    assert!(kernel.naming(BOB).is_empty(), "{:?}", kernel.naming(BOB));
}

#[tokio::test]
async fn without_the_feature_a_released_forward_deletes_nothing() {
    // An inbound flow opened through a forwarded port is dropped by the guard
    // once the port is deleted; deleting its entry would only let its peer
    // reach whoever is granted the port next.
    let kernel = KernelModel::new();
    let b = NftablesBackend::new(Arc::clone(&kernel))
        .await
        .expect("setup");
    b.allocate(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("mapping");
    settled(&b, &kernel).await;
    kernel.clear_ends();
    assert!(
        b.release_by_client(ALICE, 40_001, Proto::Udp)
            .await
            .expect("delete")
    );
    assert!(ends_after(&b, &kernel).await.is_empty());
}

#[tokio::test]
async fn a_failed_end_keeps_its_address_named_until_it_succeeds() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("consenting");
    settled(&b, &kernel).await;
    kernel.clear_ends();
    *kernel.end_failures_left.lock() = 2;
    assert!(
        b.release_by_client(ALICE, 40_001, Proto::Udp)
            .await
            .expect("the delete stands")
    );
    assert!(
        b.kernel_names_address(ALICE),
        "while its translations may live, the address is not handed to another session"
    );
    assert_eq!(
        ends_after(&b, &kernel).await,
        vec![rewritten(ALICE, 40_001, 60_001)],
        "the deletion was retried by the worker, with no request nor sweep"
    );
    settled(&b, &kernel).await;
    assert!(!b.kernel_names_address(ALICE));
}

#[tokio::test(start_paused = true)]
async fn a_deletion_that_never_succeeds_is_abandoned_within_its_bound_and_frees_the_address() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("consenting");
    settled(&b, &kernel).await;
    *kernel.end_fail_all.lock() = true;
    let t0 = tokio::time::Instant::now();
    b.release_by_client(ALICE, 40_001, Proto::Udp)
        .await
        .expect("the delete stands");
    assert!(b.kernel_names_address(ALICE));
    settled(&b, &kernel).await;
    // Five attempts with 1, 2, 4, 8 s between them and the worker's pause
    // after each: about 16 s on the one clock the worker reads.
    assert!(
        t0.elapsed() >= Duration::from_secs(15) && t0.elapsed() <= Duration::from_secs(18),
        "abandoned after {:?}",
        t0.elapsed()
    );
    settled(&b, &kernel).await;
    assert!(
        !b.kernel_names_address(ALICE),
        "an abandoned deletion frees the address"
    );
    assert_eq!(b.flow_end_stats().abandoned_total, 1);
}

#[tokio::test]
async fn a_client_changing_its_mappings_in_a_loop_is_rate_limited_and_its_queue_bounded() {
    // Giving consent is a change: it spends the per-source request budget
    // like a new port, so a loop of flips is refused long before it could
    // flood the deletions of anyone. Withdrawing it is never refused.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("first grant");
    let mut refused = 0;
    let mut applied = 0;
    for i in 0..60u16 {
        let source = if i % 2 == 0 { 5_351 } else { 40_001 };
        let before = kernel.rewrites("udp", ALICE, 40_001);
        match b
            .allocate_from(from(ALICE, source), Proto::Udp, 40_001, 60_001, LIFETIME)
            .await
        {
            Ok(_) => {
                if !before && kernel.rewrites("udp", ALICE, 40_001) {
                    applied += 1;
                }
            }
            Err(NatPmpError::RateLimited { .. }) => refused += 1,
            Err(e) => panic!("unexpected {e}"),
        }
        assert!(
            b.flow_end_stats().waiting <= warrenguard_natpmp_server::flows::MAX_PENDING_PER_ADDRESS
        );
    }
    let budget = warrenguard_config::NATPMP_RATE_LIMIT_MAX_PER_WINDOW;
    assert!(
        applied <= budget,
        "{applied} consent changes applied, {refused} refused, the budget is {budget}"
    );
    assert!(refused > 0);
    // A withdrawal and an unchanged renewal are never refused, budget or not.
    b.allocate_from(from(ALICE, 5_351), Proto::Udp, 40_001, 0, LIFETIME)
        .await
        .expect("a withdrawal or a renewal");
    b.allocate_from(from(ALICE, 5_351), Proto::Udp, 40_001, 0, LIFETIME)
        .await
        .expect("an unchanged renewal");
    assert!(!kernel.rewrites("udp", ALICE, 40_001));
}

#[tokio::test]
async fn withdrawing_consent_is_never_refused_even_with_the_budget_spent() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    // Spend the whole budget on new ports.
    for i in 0..warrenguard_config::NATPMP_RATE_LIMIT_MAX_PER_WINDOW as u16 {
        let _ = b
            .allocate_from(from(BOB, 41_000 + i), Proto::Udp, 41_000 + i, 0, LIFETIME)
            .await;
        let _ = b.release_by_client(BOB, 41_000 + i, Proto::Udp).await;
    }
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("consenting");
    for _ in 0..warrenguard_config::NATPMP_RATE_LIMIT_MAX_PER_WINDOW {
        let _ = b
            .allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_002, LIFETIME)
            .await;
        let _ = b
            .allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
            .await;
    }
    assert!(
        b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_003, LIFETIME)
            .await
            .is_err(),
        "the budget is spent"
    );
    b.allocate_from(from(ALICE, 5_351), Proto::Udp, 40_001, 0, LIFETIME)
        .await
        .expect("the client stopped asking for the stable port: never refused");
    assert!(!kernel.rewrites("udp", ALICE, 40_001));
}

#[tokio::test]
async fn re_creating_a_deleted_leg_in_a_loop_is_bounded_by_the_budget() {
    // The client holds the TCP leg on a port, then maps and deletes the UDP
    // leg on it in a loop: the re-add owns the port through the TCP leg, so
    // the allocator does not charge it; the backend does.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Tcp, 40_001, 60_001, LIFETIME)
        .await
        .expect("tcp leg");
    let mut granted = 0;
    for _ in 0..60 {
        if b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
            .await
            .is_ok()
        {
            granted += 1;
            b.release_by_client(ALICE, 40_001, Proto::Udp)
                .await
                .expect("delete");
        }
    }
    let budget = warrenguard_config::NATPMP_RATE_LIMIT_MAX_PER_WINDOW;
    assert!(
        granted <= budget + 1,
        "{granted} re-creations in one window, the budget is {budget}"
    );
}

#[tokio::test]
async fn a_worker_that_dies_is_restarted_and_its_queue_served() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    settled(&b, &kernel).await;
    // Nothing is queued at start any more: let the spawned worker run once.
    for _ in 0..100 {
        if b.flow_end_stats().worker_alive {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(b.flow_end_stats().worker_alive);
    *kernel.end_panics_left.lock() = 1;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("consenting");
    b.release_by_client(ALICE, 40_001, Proto::Udp)
        .await
        .expect("delete");
    settled(&b, &kernel).await;
    let stats = b.flow_end_stats();
    assert_eq!(stats.worker_restarts, 1, "{stats:?}");
    assert!(stats.worker_alive, "{stats:?}");
    assert!(
        ends_after(&b, &kernel)
            .await
            .contains(&socket_flows(ALICE, 40_001)),
        "the filter the dead worker ran, which covers the release's, was served by the new one"
    );
    assert!(!b.kernel_names_address(ALICE));
}

#[tokio::test]
async fn a_failed_resync_is_counted_and_retried_at_the_next_pass() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    kernel.plant("natpmp_udp_dnat", "60001", Some("10.66.0.42 . 40001"));
    kernel.plant("natpmp_udp_live", "10.66.0.42 . 40001 . 60001", None);
    kernel.fail_containing.lock().push("flush map".into());
    for _ in 0..warrenguard_natpmp_server::nftables::RESYNC_EVERY {
        b.sweep_expired().await.expect("sweep");
    }
    assert_eq!(b.flow_end_stats().resync_failures_total, 1);
    assert!(
        !kernel.naming(ALICE).is_empty(),
        "the failed resync removed nothing"
    );
    b.sweep_expired().await.expect("the next pass resyncs");
    assert!(
        kernel.naming(ALICE).is_empty(),
        "{:?}",
        kernel.naming(ALICE)
    );
}

#[tokio::test]
async fn an_unchanged_renewal_spends_no_budget() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    for _ in 0..60 {
        b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
            .await
            .expect("renewals are free");
    }
}

/// The element whose change a deletion follows, and whether that change
/// adds it (consent given) or removes it.
fn changed_element(filter: &FlowFilter) -> Option<(String, String, bool)> {
    let p = |proto| if proto == Proto::Tcp { "tcp" } else { "udp" };
    match *filter {
        FlowFilter::From {
            proto,
            addr,
            port,
            via,
        } => Some((
            format!("natpmp_{}_snat", p(proto)),
            format!("{addr} . {port}"),
            via.is_none(),
        )),
        FlowFilter::Prefix { .. }
        | FlowFilter::DnatIn { .. }
        | FlowFilter::OrigHost(_)
        | FlowFilter::ReplyHost(_) => None,
    }
}

/// Every deletion in the log follows an applied script that made the change
/// it ends: the last applied script touching the element before the deletion
/// is the one that removed it (or, for a consent given, added it).
fn assert_ends_follow_their_change(kernel: &KernelModel) {
    let events = kernel.events();
    for (i, e) in events.iter().enumerate() {
        let Event::End(f) = e else { continue };
        let Some((set, key, added)) = changed_element(f) else {
            assert!(
                events[..i].iter().any(|p| matches!(p, Event::Nft(_, true))),
                "{f:?} ran before the setup applied"
            );
            continue;
        };
        let adds = format!("add element inet warren {set} {{ {key}");
        let deletes = format!("delete element inet warren {set} {{ {key}");
        let flush = if set.ends_with("_live") {
            format!("flush set inet warren {set}")
        } else {
            format!("flush map inet warren {set}")
        };
        let last = events[..i].iter().rev().find_map(|p| match p {
            Event::Nft(script, true)
                if script.contains(&adds)
                    || script.contains(&deletes)
                    || script.contains(&flush)
                    || script.contains("delete table inet warren") =>
            {
                Some(script)
            }
            _ => None,
        });
        let ok = last.is_some_and(|script| {
            let ends_with_add = script
                .lines()
                .rev()
                .find(|l| {
                    l.starts_with(&adds)
                        || l.starts_with(&deletes)
                        || l.starts_with(&flush)
                        || l.starts_with("delete table")
                })
                .is_some_and(|l| l.starts_with(&adds));
            ends_with_add == added
        });
        assert!(
            ok,
            "deletion {f:?} ran before the nft change it follows: {events:#?}"
        );
    }
}

#[tokio::test]
async fn every_deletion_follows_the_nft_change_it_ends_on_every_path() {
    for bidirectional in [true, false] {
        let kernel = KernelModel::new();
        // Each element script takes long enough for an early deletion to show.
        *kernel.delay.lock() = Duration::from_millis(20);
        let b = if bidirectional {
            backend(&kernel).await
        } else {
            NftablesBackend::new(Arc::clone(&kernel))
                .await
                .expect("setup")
        };
        let t0 = Instant::now();
        let src = |p| {
            if bidirectional {
                from(ALICE, p)
            } else {
                from(ALICE, 5_351)
            }
        };
        // Grant, consent withdrawn and given back (bidirectional), port moved.
        idle(&b, &kernel).await;
        b.allocate_from(src(40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
            .await
            .expect("grant");
        idle(&b, &kernel).await;
        b.allocate_from(from(ALICE, 5_351), Proto::Udp, 40_001, 60_001, LIFETIME)
            .await
            .expect("renewal from another port");
        idle(&b, &kernel).await;
        b.allocate_from(src(40_001), Proto::Udp, 40_001, 60_002, LIFETIME)
            .await
            .expect("moved");
        // Deleted by the client, then by the cleanup worker's path.
        idle(&b, &kernel).await;
        b.release_by_client(ALICE, 40_001, Proto::Udp)
            .await
            .expect("delete");
        idle(&b, &kernel).await;
        let bob = b
            .allocate_from(from(BOB, 40_002), Proto::Udp, 40_002, 60_003, LIFETIME)
            .await
            .expect("bob");
        idle(&b, &kernel).await;
        b.release(&bob).await.expect("cleanup worker release");
        // A failed install removed on its own.
        kernel
            .fail_containing
            .lock()
            .push("natpmp_udp_dnat { 60004".into());
        idle(&b, &kernel).await;
        let _ = b
            .allocate_from(from(BOB, 40_002), Proto::Udp, 40_002, 60_004, LIFETIME)
            .await;
        // Expiry by the sweep, then a rebuild after a flush.
        idle(&b, &kernel).await;
        b.allocate_from_at(
            from(ALICE, 40_001),
            Proto::Udp,
            40_001,
            60_005,
            LIFETIME,
            t0,
        )
        .await
        .expect("expiring");
        idle(&b, &kernel).await;
        b.sweep_expired_at(t0 + LIFETIME + Duration::from_secs(1))
            .await
            .expect("sweep");
        idle(&b, &kernel).await;
        b.allocate_from(src(40_003), Proto::Udp, 40_003, 60_006, LIFETIME)
            .await
            .expect("before the flush");
        b.allocator().take_active_for_port(60_006);
        kernel.flush_ruleset();
        idle(&b, &kernel).await;
        b.sweep_expired().await.expect("rebuild");
        settled(&b, &kernel).await;
        let deletions = kernel
            .events()
            .iter()
            .filter(|e| matches!(e, Event::End(_)))
            .count();
        if bidirectional {
            assert!(deletions >= 6, "{:#?}", kernel.events());
        } else {
            assert_eq!(
                deletions,
                0,
                "without the option no socket has a rewrite, so nothing is ever deleted: {:#?}",
                kernel.events()
            );
        }
        assert_ends_follow_their_change(&kernel);
    }
}

#[tokio::test]
async fn a_failed_release_ends_nothing() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("grant");
    settled(&b, &kernel).await;
    kernel.clear_ends();
    kernel.arm_failure();
    b.release_by_client(ALICE, 40_001, Proto::Udp)
        .await
        .expect_err("the nft change failed");
    assert!(
        ends_after(&b, &kernel).await.is_empty(),
        "the mapping still stands, so its flows are valid"
    );
}

#[tokio::test]
async fn without_the_tool_nothing_is_queued_and_no_address_is_claimed_for_it() {
    let kernel = KernelModel::new();
    *kernel.tool_missing.lock() = true;
    let b = backend(&kernel).await;
    assert!(!b.flow_end_stats().tool_available);
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("grant");
    b.release_by_client(ALICE, 40_001, Proto::Udp)
        .await
        .expect("delete");
    settled(&b, &kernel).await;
    assert!(
        !b.kernel_names_address(ALICE),
        "the guard keeps a stale flow from delivering; a deletion that cannot run claims nothing"
    );
    assert!(kernel.ends().is_empty());
    assert!(b.flow_end_stats().skipped_total >= 2);
}

#[tokio::test]
async fn the_forward_guard_is_installed_without_the_feature_too() {
    let kernel = KernelModel::new();
    let _b = NftablesBackend::new(Arc::clone(&kernel))
        .await
        .expect("setup");
    let setup = &kernel.scripts()[0];
    assert!(
        setup.contains(&warrenguard_natpmp_server::nftables::render_forward_guard_setup("warren")),
        "{setup}"
    );
    for proto in ["tcp", "udp"] {
        assert!(setup.contains(&format!(
            "add rule inet warren natpmp_mapping_guard ct mark and {m:#010x} == {m:#010x} meta l4proto {proto} ct reply ip saddr . ct reply proto-src . ct original proto-dst != @natpmp_{proto}_live drop",
            m = CT_MARK_MAPPED_DNAT
        )), "a forwarded flow whose exact forward is gone is dropped, option off: {setup}");
    }
}

#[tokio::test]
async fn without_the_feature_a_forward_installs_its_live_twin() {
    let kernel = KernelModel::new();
    let b = NftablesBackend::new(Arc::clone(&kernel))
        .await
        .expect("setup");
    b.allocate(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("grant");
    assert!(kernel.holds("natpmp_udp_dnat", "60001"));
    assert!(kernel.holds("natpmp_udp_live", "10.66.0.42 . 40001 . 60001"));
    assert!(
        !kernel.rewrites("udp", ALICE, 40_001),
        "no rewrite without the feature"
    );
    b.release_by_client(ALICE, 40_001, Proto::Udp)
        .await
        .expect("delete");
    assert!(kernel.elements().is_empty(), "{:?}", kernel.elements());
    assert_coherent(&kernel);
}

#[tokio::test]
async fn an_element_no_ledger_entry_backs_is_gone_after_the_next_sweep_in_both_modes() {
    for bidirectional in [true, false] {
        let kernel = KernelModel::new();
        let b = if bidirectional {
            backend(&kernel).await
        } else {
            NftablesBackend::new(Arc::clone(&kernel))
                .await
                .expect("setup")
        };
        let src = if bidirectional { 40_002 } else { 5_351 };
        b.allocate_from(from(BOB, src), Proto::Udp, 40_002, 60_002, LIFETIME)
            .await
            .expect("bob");
        let bob_before = kernel.naming(BOB);
        // Alice's elements, written behind the daemon's back: no record, no
        // allocation.
        kernel.plant("natpmp_udp_dnat", "60001", Some("10.66.0.42 . 40001"));
        kernel.plant("natpmp_udp_live", "10.66.0.42 . 40001 . 60001", None);
        kernel.plant("natpmp_tcp_dnat", "60009", Some("10.66.0.42 . 40009"));
        kernel.plant("natpmp_tcp_live", "10.66.0.42 . 40009 . 60009", None);
        if bidirectional {
            kernel.plant(
                "natpmp_udp_snat",
                "10.66.0.42 . 40001",
                Some("203.0.113.1 . 60001"),
            );
            kernel.plant(
                "natpmp_udp_rewrite",
                "10.66.0.42 . 40001 . 203.0.113.1 . 60001",
                None,
            );
        }
        for _ in 0..warrenguard_natpmp_server::nftables::RESYNC_EVERY {
            b.sweep_expired().await.expect("sweep");
        }
        assert!(
            kernel.naming(ALICE).is_empty(),
            "bidirectional {bidirectional}: {:?}",
            kernel.naming(ALICE)
        );
        assert_eq!(
            kernel.naming(BOB),
            bob_before,
            "a backed mapping is untouched"
        );
        assert_coherent(&kernel);
    }
}

/// A Both rule: a consenting UDP leg and an inbound-only TCP leg on one
/// internal port, as the client asks for a stable source port.
async fn both_rule(b: &NftablesBackend<KernelModel>) {
    b.allocate_from(from(ALICE, 47_001), Proto::Udp, 47_001, 60_001, LIFETIME)
        .await
        .expect("udp leg");
    b.allocate_from(from(ALICE, 47_001), Proto::Tcp, 47_001, 60_001, LIFETIME)
        .await
        .expect("tcp leg");
}

#[tokio::test]
async fn a_both_rule_leaves_nothing_for_its_address_whichever_order_its_legs_are_deleted() {
    for order in [[Proto::Tcp, Proto::Udp], [Proto::Udp, Proto::Tcp]] {
        let kernel = KernelModel::new();
        let b = backend(&kernel).await;
        both_rule(&b).await;
        assert!(kernel.rewrites("udp", ALICE, 47_001));
        for proto in order {
            assert!(
                b.release_by_client(ALICE, 47_001, proto)
                    .await
                    .expect("delete")
            );
        }
        assert!(
            kernel.naming(ALICE).is_empty(),
            "{order:?}: {:?}",
            kernel.naming(ALICE)
        );
        assert!(b.allocator().snapshot_active().is_empty());
        settled(&b, &kernel).await;
        settled(&b, &kernel).await;
        assert!(!b.kernel_names_address(ALICE));
    }
}

#[tokio::test]
async fn one_leg_deleted_leaves_the_other_whole_and_backed() {
    for (deleted, kept) in [(Proto::Tcp, "udp"), (Proto::Udp, "tcp")] {
        let kernel = KernelModel::new();
        let b = backend(&kernel).await;
        both_rule(&b).await;
        b.release_by_client(ALICE, 47_001, deleted)
            .await
            .expect("delete");
        let left = kernel.naming(ALICE);
        assert!(
            left.iter()
                .all(|(set, _)| set.starts_with(&format!("natpmp_{kept}_"))),
            "only the {kept} leg is left: {left:?}"
        );
        assert_eq!(
            b.allocator().snapshot_active().len(),
            1,
            "and the ledger backs it"
        );
        assert_eq!(
            kernel.rewrites("udp", ALICE, 47_001),
            kept == "udp",
            "the rewrite goes with the UDP leg and only with it"
        );
        assert_coherent(&kernel);
    }
}

#[tokio::test]
async fn without_the_feature_a_forward_moved_to_another_port_deletes_nothing() {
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
    settled(&b, &kernel).await;
    kernel.clear_ends();
    b.allocate(ALICE, Proto::Udp, 40_001, 60_002, LIFETIME)
        .await
        .expect("moved");
    assert!(
        ends_after(&b, &kernel).await.is_empty(),
        "the old port's flows stay under the guard, which drops them"
    );
}

#[tokio::test]
async fn a_request_never_waits_on_a_flow_deletion() {
    // A deletion walks the whole conntrack table; it runs on the worker,
    // never inside a request nor under the operation lock.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    settled(&b, &kernel).await;
    *kernel.end_delay.lock() = Duration::from_secs(5);
    b.allocate_from(from(ALICE, 40_001), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("consenting");
    let started = std::time::Instant::now();
    b.release_by_client(ALICE, 40_001, Proto::Udp)
        .await
        .expect("delete");
    b.allocate_from(from(BOB, 40_002), Proto::Udp, 40_002, 60_002, LIFETIME)
        .await
        .expect("another client's request");
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the requests waited {:?} behind a deletion",
        started.elapsed()
    );
}

#[tokio::test]
async fn a_forward_reaped_then_granted_again_keeps_its_flows() {
    // The reaper released the forward while its peers kept sending. The
    // client comes back and gets the identical forward: its flows were kept
    // under the guard, which lets them through again, so nothing may have
    // deleted or marked them meanwhile, even with the tool failing once.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.allocate_from(from(ALICE, 5_351), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("forward");
    settled(&b, &kernel).await;
    kernel.clear_ends();
    *kernel.end_failures_left.lock() = 1;
    let alloc = b.allocator().snapshot_active()[0].clone();
    b.release(&alloc).await.expect("reaped");
    tokio::time::sleep(Duration::from_millis(100)).await;
    b.allocate_from(from(ALICE, 5_351), Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect("the identical forward again");
    assert!(
        ends_after(&b, &kernel).await.is_empty(),
        "the retry would have ended the new forward's flows"
    );
}

#[tokio::test]
async fn consent_is_given_at_most_the_budget_a_minute_and_again_once_the_minute_passed() {
    // A flip through the client takes seconds, so a bench cannot reach the
    // figure; here every request lands at one instant. The new port spends
    // the first unit of the minute, each consent given one more, and no
    // withdrawal spends anything.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let budget = warrenguard_config::NATPMP_RATE_LIMIT_MAX_PER_WINDOW;
    let t0 = Instant::now();
    b.allocate_from_at(from(ALICE, 5_351), Proto::Udp, 40_001, 0, LIFETIME, t0)
        .await
        .expect("an inbound forward");
    let mut given = 0;
    loop {
        match b
            .allocate_from_at(from(ALICE, 40_001), Proto::Udp, 40_001, 0, LIFETIME, t0)
            .await
        {
            Ok(_) => {
                assert!(kernel.rewrites("udp", ALICE, 40_001));
                given += 1;
            }
            Err(NatPmpError::RateLimited { .. }) => break,
            Err(e) => panic!("unexpected {e}"),
        }
        b.allocate_from_at(from(ALICE, 5_351), Proto::Udp, 40_001, 0, LIFETIME, t0)
            .await
            .expect("a withdrawal is never refused");
        assert!(given < budget, "{given} consents given within one instant");
    }
    assert_eq!(given, budget - 1, "the budget is {budget} changes a minute");
    assert!(!kernel.rewrites("udp", ALICE, 40_001));

    let window = Duration::from_secs(warrenguard_config::NATPMP_RATE_LIMIT_WINDOW_SECS);
    b.allocate_from_at(
        from(ALICE, 40_001),
        Proto::Udp,
        40_001,
        0,
        LIFETIME,
        t0 + window + Duration::from_millis(1),
    )
    .await
    .expect("once the minute passed, consent is given again");
    assert!(kernel.rewrites("udp", ALICE, 40_001));
}

/// An executor that applies nothing and keeps every script, for a table too
/// large for [`KernelModel`] to replay one transaction at a time. A script
/// writing elements takes `element_delay`.
#[derive(Default)]
struct Tally {
    scripts: Mutex<Vec<String>>,
    element_delay: Mutex<Duration>,
}

impl Tally {
    /// The scripts run from index `from` on that write elements.
    fn element_scripts_since(&self, from: usize) -> Vec<String> {
        self.scripts.lock()[from..]
            .iter()
            .filter(|s| s.contains(" element "))
            .cloned()
            .collect()
    }
}

impl NftExecutor for Tally {
    fn run_script(
        &self,
        script: &str,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        self.scripts.lock().push(script.to_string());
        let delay = if script.contains(" element ") {
            *self.element_delay.lock()
        } else {
            Duration::ZERO
        };
        async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            Ok(())
        }
    }
}

#[tokio::test]
async fn at_ten_thousand_mappings_a_sweep_writes_nothing_and_a_resync_is_one_transaction() {
    // Section 3 quater of the bench checklist, which the bench could only
    // approach with an equivalent `nft` script: what one sweep costs with
    // 10 000 forwards held, and what a client's request waits for meanwhile.
    let nft = Arc::new(Tally::default());
    let b = NftablesBackend::with_bidirectional(Arc::clone(&nft), None, mapping())
        .await
        .expect("setup");
    // Restored the way a restarting exit restores its saved forwards: one
    // request at a time would only time the requests.
    let per_client = warrenguard_config::NATPMP_QUOTA_PER_CLIENT_IP;
    let first = u32::from(Ipv4Addr::new(10, 66, 8, 0));
    let t0 = Instant::now();
    let saved: Vec<Allocation> = (0..10_000u16)
        .map(|i| Allocation {
            external_port: 49_152 + i,
            internal_ip: Ipv4Addr::from(first + u32::from(i) / per_client as u32),
            internal_port: 40_000 + i % per_client as u16,
            proto: Proto::Udp,
            expires_at: t0 + LIFETIME,
        })
        .collect();
    assert_eq!(b.restore(saved).await.len(), 10_000);
    let now = t0 + Duration::from_secs(1);
    let mut writes = Vec::new();
    for _ in 0..warrenguard_natpmp_server::nftables::RESYNC_EVERY {
        let before = nft.scripts.lock().len();
        b.sweep_expired_at(now).await.expect("a sweep");
        writes.push(nft.element_scripts_since(before));
    }
    let (resyncs, ordinary): (Vec<_>, Vec<_>) = writes.into_iter().partition(|w| !w.is_empty());
    assert_eq!(ordinary.len(), 9, "an ordinary pass writes no element");
    assert_eq!(resyncs.len(), 1, "one pass in ten resyncs");
    assert_eq!(resyncs[0].len(), 1, "a resync is one transaction");
    let live = resyncs[0][0]
        .lines()
        .filter(|l| l.starts_with("add element") && l.contains("natpmp_udp_live"))
        .count();
    assert_eq!(live, 10_000, "and it carries every forward");

    // The next resync takes as long as one `nft` call; a request issued
    // meanwhile waits for that call, then makes its own, never one call per
    // forward held.
    let call = Duration::from_millis(300);
    *nft.element_delay.lock() = call;
    for _ in 1..warrenguard_natpmp_server::nftables::RESYNC_EVERY {
        b.sweep_expired_at(now).await.expect("an ordinary pass");
    }
    let request = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let started = std::time::Instant::now();
        b.allocate_from(from(BOB, 5_351), Proto::Udp, 40_001, 0, LIFETIME)
            .await
            .expect("a request during the resync");
        started.elapsed()
    };
    let (swept, waited) = tokio::join!(b.sweep_expired_at(now), request);
    swept.expect("the resync");
    assert!(
        nft.scripts
            .lock()
            .iter()
            .rev()
            .nth(1)
            .is_some_and(|s| s.contains("flush")),
        "the request ran right after the resync"
    );
    assert!(
        waited < call * 3,
        "the request waited {waited:?} behind a resync of 10 000 forwards"
    );
}

/// The mapping of `ip`'s socket 40 001 to public port `ext`, consenting.
async fn consenting(b: &NftablesBackend<KernelModel>, ip: Ipv4Addr, ext: u16) -> Allocation {
    b.allocate_from(from(ip, 40_001), Proto::Udp, 40_001, ext, LIFETIME)
        .await
        .expect("a consenting mapping")
}

/// Where `filter` was asked in the kernel's log, the first time.
fn asked_at(kernel: &KernelModel, filter: &FlowFilter) -> usize {
    kernel
        .events()
        .iter()
        .position(|e| matches!(e, Event::End(f) if f == filter))
        .unwrap_or_else(|| panic!("{filter:?} never ran"))
}

#[tokio::test(start_paused = true)]
async fn a_tool_missing_at_start_is_tried_again_and_cleaning_resumes() {
    let kernel = KernelModel::new();
    *kernel.tool_missing.lock() = true;
    let b = backend(&kernel).await;
    let ends = b.flow_ends();
    assert!(!ends.stats().tool_available);
    assert!(
        ends.clean_address(ALICE).is_none(),
        "no cleaning while the tool cannot run"
    );
    *kernel.tool_missing.lock() = false;
    tokio::time::sleep(warrenguard_natpmp_server::flows::REPROBE_INTERVAL + Duration::from_secs(1))
        .await;
    assert!(ends.stats().tool_available, "tried again");
    let answer = ends.clean_address(ALICE).expect("cleaning resumes");
    assert!(
        tokio::time::timeout(Duration::from_secs(600), answer)
            .await
            .expect("answered in time")
            .expect("answered"),
        "both deletions ran"
    );
    let ran = kernel.ends();
    assert!(ran.contains(&FlowFilter::OrigHost(ALICE)), "{ran:?}");
    assert!(ran.contains(&FlowFilter::ReplyHost(ALICE)), "{ran:?}");
}

#[tokio::test(start_paused = true)]
async fn a_cleaning_whose_deletion_keeps_failing_answers_no() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    settled(&b, &kernel).await;
    *kernel.end_fail_all.lock() = true;
    let answer = b
        .flow_ends()
        .clean_address(ALICE)
        .expect("the tool answered");
    assert!(
        !tokio::time::timeout(Duration::from_secs(600), answer)
            .await
            .expect("answered in time")
            .expect("answered")
    );
}

#[tokio::test(start_paused = true)]
async fn a_cleaning_completes_while_client_changes_keep_the_worker_busy() {
    // Twenty clients withdraw their consent while each call takes a second,
    // and keep the change lane full; a cleaning queued behind them still
    // completes within its share of the calls, not after the twenty.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    for i in 0..20u8 {
        consenting(&b, Ipv4Addr::new(10, 66, 3, i), 60_200 + u16::from(i)).await;
    }
    settled(&b, &kernel).await;
    *kernel.end_delay.lock() = Duration::from_secs(1);
    for i in 0..20u8 {
        b.allocate_from(
            from(Ipv4Addr::new(10, 66, 3, i), 5_351),
            Proto::Udp,
            40_001,
            60_200 + u16::from(i),
            LIFETIME,
        )
        .await
        .expect("consent withdrawn");
    }
    let queued_at = kernel.events().len();
    let answer = b
        .flow_ends()
        .clean_address(ALICE)
        .expect("the tool answered");
    assert!(
        tokio::time::timeout(Duration::from_secs(600), answer)
            .await
            .expect("answered in time")
            .expect("answered")
    );
    let done = asked_at(&kernel, &FlowFilter::ReplyHost(ALICE));
    let calls = kernel.events()[queued_at..=done]
        .iter()
        .filter(|e| matches!(e, Event::End(_)))
        .count();
    let share = warrenguard_natpmp_server::flows::CLEAN_SHARE as usize;
    assert!(
        calls <= 2 * (share + 1) + 1,
        "the cleaning took {calls} calls behind the changes"
    );
}

#[tokio::test(start_paused = true)]
async fn a_cleaning_completes_while_reaps_keep_the_worker_busy() {
    // Twenty forwards left behind are reaped while each call takes a second:
    // their filters keep the highest lane ready, and a cleaning queued behind
    // them still completes within its share of the calls.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let mut left = Vec::new();
    for i in 0..20u8 {
        left.push(consenting(&b, Ipv4Addr::new(10, 66, 5, i), 60_300 + u16::from(i)).await);
    }
    settled(&b, &kernel).await;
    *kernel.end_delay.lock() = Duration::from_secs(1);
    for alloc in &left {
        b.release(alloc).await.expect("reaped");
    }
    let queued_at = kernel.events().len();
    let answer = b
        .flow_ends()
        .clean_address(ALICE)
        .expect("the tool answered");
    assert!(
        tokio::time::timeout(Duration::from_secs(600), answer)
            .await
            .expect("answered in time")
            .expect("answered")
    );
    let done = asked_at(&kernel, &FlowFilter::ReplyHost(ALICE));
    let calls = kernel.events()[queued_at..=done]
        .iter()
        .filter(|e| matches!(e, Event::End(_)))
        .count();
    let share = warrenguard_natpmp_server::flows::CLEAN_SHARE as usize;
    assert!(
        calls <= 2 * (share + 1) + 1,
        "the cleaning took {calls} calls behind the reaps"
    );
}

/// An executor whose deletions report scripted counts, then 0, each after
/// `pause` of real time.
struct Counts {
    left: Mutex<std::collections::VecDeque<Result<usize, &'static str>>>,
    asked: Mutex<Vec<FlowFilter>>,
    pause: Duration,
    /// Every script, and whether a filter had been asked before it.
    scripts: Mutex<Vec<(String, usize)>>,
    guard_fails: bool,
}

impl Counts {
    fn new(counts: impl IntoIterator<Item = Result<usize, &'static str>>, pause: Duration) -> Self {
        Self {
            left: Mutex::new(counts.into_iter().collect()),
            asked: Mutex::new(Vec::new()),
            pause,
            scripts: Mutex::new(Vec::new()),
            guard_fails: false,
        }
    }
}

impl NftExecutor for Counts {
    async fn run_script(&self, script: &str) -> Result<(), String> {
        let asked = self.asked.lock().len();
        self.scripts.lock().push((script.to_string(), asked));
        if self.guard_fails && script.contains(DEAD_FLOW_TABLE) {
            return Err("Error: Could not process rule: Operation not permitted".into());
        }
        Ok(())
    }

    fn end_flows(
        &self,
        filter: &FlowFilter,
    ) -> impl std::future::Future<Output = Result<usize, NatPmpError>> + Send {
        self.asked.lock().push(*filter);
        let next = self.left.lock().pop_front().unwrap_or(Ok(0));
        let pause = self.pause;
        async move {
            tokio::time::sleep(pause).await;
            next.map_err(|reason| NatPmpError::Backend(reason.into()))
        }
    }
}

#[tokio::test]
async fn the_start_up_marking_runs_each_filter_once_and_again_only_after_its_bound() {
    // A marking leaves the entries in place, so a second pass would count
    // them again: only a call cut short by its bound runs once more.
    let pool = [(std::net::IpAddr::V4(Ipv4Addr::new(10, 66, 0, 0)), 16)];
    let nft = Counts::new(
        [
            Ok(500),
            Err(warrenguard_natpmp_server::flows::CONNTRACK_TIMED_OUT),
            Ok(7),
        ],
        Duration::ZERO,
    );
    assert!(
        warrenguard_natpmp_server::nftables::end_pool_flows_within(
            &nft,
            &pool,
            Duration::from_secs(10)
        )
        .await
    );
    let prefix = FlowFilter::Prefix {
        addr: pool[0].0,
        len: 16,
    };
    let dnat = FlowFilter::DnatIn { v6: false };
    assert_eq!(
        *nft.asked.lock(),
        [prefix, dnat, dnat],
        "500 marked; a call cut short, then 7"
    );
    let scripts = nft.scripts.lock().clone();
    assert!(
        scripts
            .first()
            .is_some_and(|(s, asked)| s.contains(DEAD_FLOW_TABLE) && *asked == 0),
        "the dead-flow guard is installed before the first marking: {scripts:?}"
    );
}

#[tokio::test]
async fn a_start_up_marking_whose_guard_cannot_be_installed_marks_nothing() {
    // A flow marked dead with nothing to drop it would keep delivering: the
    // pool serves at once instead, every draw counted.
    let pool = [(std::net::IpAddr::V4(Ipv4Addr::new(10, 66, 0, 0)), 16)];
    let mut nft = Counts::new([Ok(5), Ok(5)], Duration::ZERO);
    nft.guard_fails = true;
    assert!(
        !warrenguard_natpmp_server::nftables::end_pool_flows_within(
            &nft,
            &pool,
            Duration::from_secs(10)
        )
        .await
    );
    assert!(nft.asked.lock().is_empty(), "{:?}", nft.asked.lock());
}

#[tokio::test]
async fn the_start_up_deletion_stops_at_its_budget_and_says_so() {
    let pool = [(std::net::IpAddr::V4(Ipv4Addr::new(10, 66, 0, 0)), 16)];
    let nft = Counts::new(
        std::iter::repeat_n(
            Err(warrenguard_natpmp_server::flows::CONNTRACK_TIMED_OUT),
            1_000,
        ),
        Duration::from_millis(20),
    );
    let started = std::time::Instant::now();
    assert!(
        !warrenguard_natpmp_server::nftables::end_pool_flows_within(
            &nft,
            &pool,
            Duration::from_millis(200)
        )
        .await,
        "a table whose walk never finishes within the budget is not cleared"
    );
    assert!(started.elapsed() < Duration::from_millis(400));
}

#[tokio::test]
async fn a_start_up_deletion_the_tool_refuses_ends_at_once() {
    // A host without the tool: the pool must serve at once, not after the
    // budget.
    let pool = [(std::net::IpAddr::V4(Ipv4Addr::new(10, 66, 0, 0)), 16)];
    let nft = Counts::new(
        std::iter::repeat_n(
            Err("failed to spawn conntrack: system tool `conntrack` is not installed"),
            100,
        ),
        Duration::ZERO,
    );
    let started = std::time::Instant::now();
    assert!(
        !warrenguard_natpmp_server::nftables::end_pool_flows_within(
            &nft,
            &pool,
            Duration::from_secs(60)
        )
        .await
    );
    assert_eq!(nft.asked.lock().len(), 1, "asked once");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn a_tool_that_starts_failing_is_held_unavailable_then_tried_again() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    settled(&b, &kernel).await;
    *kernel.end_fail_all.lock() = true;
    let ends = b.flow_ends();
    let first = ends
        .clean_address(ALICE)
        .expect("the tool answered at start");
    let second = ends.clean_address(BOB).expect("the tool answered at start");
    assert!(
        !tokio::time::timeout(Duration::from_secs(600), first)
            .await
            .expect("answered in time")
            .expect("answered")
    );
    assert!(
        !tokio::time::timeout(Duration::from_secs(600), second)
            .await
            .expect("answered in time")
            .expect("answered")
    );
    assert!(!ends.stats().tool_available, "held unavailable");
    assert!(
        ends.clean_address(ALICE).is_none(),
        "nothing more is queued"
    );
    *kernel.end_fail_all.lock() = false;
    tokio::time::sleep(warrenguard_natpmp_server::flows::REPROBE_INTERVAL + Duration::from_secs(1))
        .await;
    assert!(ends.stats().tool_available, "tried again and back");
}

#[tokio::test(start_paused = true)]
async fn a_cleaning_marks_dead_only_after_the_dead_flow_guard_applied() {
    // A flow marked dead with nothing to drop it would keep delivering to
    // the next holder of its address: each marking follows the guard.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    settled(&b, &kernel).await;
    let answer = b
        .flow_ends()
        .clean_address(ALICE)
        .expect("the tool answered");
    assert!(
        tokio::time::timeout(Duration::from_secs(600), answer)
            .await
            .expect("answered in time")
            .expect("answered")
    );
    let events = kernel.events();
    let mut marked = 0;
    for (i, e) in events.iter().enumerate() {
        let Event::End(f) = e else { continue };
        assert!(f.marks_dead(), "a cleaning deletes nothing: {f:?}");
        marked += 1;
        assert!(
            i > 0 && matches!(&events[i - 1], Event::Nft(s, true) if s.contains(DEAD_FLOW_TABLE)),
            "{f:?} was not preceded by an applied guard: {events:#?}"
        );
    }
    assert_eq!(marked, 2, "its source and its replies");
}

#[tokio::test(start_paused = true)]
async fn a_marking_whose_guard_cannot_be_installed_never_runs_and_the_cleaning_answers_no() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    settled(&b, &kernel).await;
    kernel.clear_ends();
    kernel
        .fail_containing
        .lock()
        .extend(std::iter::repeat_n(DEAD_FLOW_TABLE.to_string(), 64));
    let answer = b
        .flow_ends()
        .clean_address(ALICE)
        .expect("the tool answered");
    assert!(
        !tokio::time::timeout(Duration::from_secs(600), answer)
            .await
            .expect("answered in time")
            .expect("answered"),
        "an address whose flows could not be marked is not cleaned"
    );
    assert!(
        !kernel
            .events()
            .iter()
            .any(|e| matches!(e, Event::End(f) if f.marks_dead())),
        "nothing was marked without its guard: {:#?}",
        kernel.events()
    );
}

#[tokio::test]
async fn a_guard_that_cannot_be_installed_at_start_holds_the_tool_unavailable() {
    let kernel = KernelModel::new();
    kernel
        .fail_containing
        .lock()
        .push(DEAD_FLOW_TABLE.to_string());
    let b = backend(&kernel).await;
    assert!(
        !b.flow_end_stats().tool_available,
        "the marking and its guard are one capability"
    );
    assert!(b.flow_ends().clean_address(ALICE).is_none());
}

#[tokio::test(start_paused = true)]
async fn the_worker_installs_the_dead_flow_guard_again_on_a_timer() {
    // A ruleset reload flushes every table: the dead flows marked earlier
    // would deliver again until the guard is back.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    settled(&b, &kernel).await;
    let guards = || kernel.guard_installs();
    let before = guards();
    tokio::time::sleep(
        warrenguard_natpmp_server::nftables::DEAD_FLOW_GUARD_REASSERT * 3 + Duration::from_secs(1),
    )
    .await;
    assert!(
        guards() >= before + 3,
        "{} guard installs in three periods",
        guards() - before
    );
}

#[tokio::test]
async fn without_the_feature_every_flow_a_previous_daemon_rewrote_is_dropped() {
    // A daemon that ran the option leaves rewritten flows in conntrack; one
    // started without it holds no rewrite, so every flow carrying the
    // rewrite mark is a previous daemon's. Its entry is kept (deleting it
    // would free its public port), so the guard must drop it, or the socket
    // would keep leaving from a port nobody maps.
    let kernel = KernelModel::new();
    let _b = NftablesBackend::new(Arc::clone(&kernel))
        .await
        .expect("setup");
    let setup = &kernel.scripts()[0];
    assert!(
        rule_lines(setup).contains(
            &format!(
                "add rule inet warren natpmp_mapping_guard ct mark and {m:#010x} == {m:#010x} drop",
                m = CT_MARK_MAPPED_SNAT
            )
            .as_str()
        ),
        "{setup}"
    );
    let b = backend(&kernel).await;
    let with_option = &kernel.scripts()[1];
    assert!(
        !with_option.contains(&format!(
            "ct mark and {m:#010x} == {m:#010x} drop",
            m = CT_MARK_MAPPED_SNAT
        )),
        "with the option a rewrite stands while its mapping consents: {with_option}"
    );
    drop(b);
}
