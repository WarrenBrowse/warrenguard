//! Bidirectional port-forward mappings (RFC 6886 section 3.3): a live mapping
//! also rewrites the SOURCE of what its inner socket sends, and a session of the
//! same exit may reach a forwarded port (hairpin).
//!
//! Two layers of proof. The render tests pin the nft text of every script. The
//! lifecycle tests drive the real backend against [`KernelModel`], an executor
//! that applies each script the way the kernel applies an `nft -f -`
//! transaction (all or nothing, `add` of an existing key with other data and
//! `delete` of a missing key both abort it), and check after EVERY script that
//! the DNAT, SNAT and live elements of a mapping exist together or not at all.
//! The packet-level proof (what a peer actually sees) is the netns test in
//! warren-core, which loads these scripts into a real kernel.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use warrenguard_natpmp_server::nftables::{
    BidirectionalMapping, CT_MARK_HAIRPIN, CT_MARK_MAPPED_DNAT, CT_MARK_MAPPED_SNAT, NftExecutor,
    NftablesBackend, render_absent_mapping, render_add_mapping, render_bidirectional_setup,
    render_delete_mapping, render_liveness_refresh,
};
use warrenguard_natpmp_server::{PortForwardingBackend, Proto};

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

// ---------------------------------------------------------------- render ---

#[test]
fn the_source_rewrite_runs_ahead_of_the_image_masquerade() {
    // Two nat chains on one hook: the first that binds a translation wins and
    // the image's `masquerade fully-random` chain (priority srcnat) would be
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
fn only_a_source_named_by_a_live_mapping_is_rewritten() {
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
            "add rule inet warren natpmp_snat meta l4proto tcp snat ip to ip saddr . tcp sport map @natpmp_tcp_snat",
            "add rule inet warren natpmp_snat meta l4proto udp snat ip to ip saddr . udp sport map @natpmp_udp_snat",
        ],
        "the only source rewrites are the per-mapping lookups: an unmapped socket must fall \
         through to the image masquerade untouched"
    );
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
    let hairpin: Vec<&str> = rule_lines(&s)
        .into_iter()
        .filter(|l| l.contains(&format!("{CT_MARK_HAIRPIN:#010x}")))
        .collect();
    assert_eq!(
        hairpin.len(),
        1,
        "exactly one rule sets the hairpin mark, got {hairpin:?}"
    );
    assert!(
        hairpin[0].contains("meta l4proto @natpmp_alive"),
        "the hairpin mark must lapse with the daemon, got {}",
        hairpin[0]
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
    assert_eq!(drops.len(), 4, "{drops:?}");
    for proto in ["tcp", "udp"] {
        assert!(drops.contains(&format!(
            "add rule inet warren natpmp_mapping_guard ct mark and {m:#010x} == {m:#010x} meta l4proto {proto} ct reply ip saddr . ct reply proto-src . ct original ip daddr . ct original proto-dst != @natpmp_{proto}_live drop",
            m = CT_MARK_MAPPED_DNAT
        ).as_str()));
        assert!(drops.contains(&format!(
            "add rule inet warren natpmp_mapping_guard ct mark and {m:#010x} == {m:#010x} meta l4proto {proto} ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst != @natpmp_{proto}_live drop",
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
        "add rule inet warren natpmp_mark_snat ct state new ct status snat meta l4proto udp ct original ip saddr . ct original proto-src . ct reply ip daddr . ct reply proto-dst @natpmp_udp_live ct mark set ct mark or {CT_MARK_MAPPED_SNAT:#010x}"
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
fn add_mapping_installs_the_three_elements_together() {
    assert_eq!(
        render_add_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC),
        "add element inet warren natpmp_udp_dnat { 60001 : 10.66.0.42 . 40001 }\n\
         add element inet warren natpmp_udp_snat { 10.66.0.42 . 40001 : 203.0.113.1 . 60001 }\n\
         add element inet warren natpmp_udp_live { 10.66.0.42 . 40001 . 203.0.113.1 . 60001 }\n"
    );
}

#[test]
fn delete_mapping_removes_the_three_elements_together() {
    assert_eq!(
        render_delete_mapping("warren", Proto::Tcp, 60_001, ALICE, 40_001, PUBLIC),
        "delete element inet warren natpmp_tcp_dnat { 60001 }\n\
         delete element inet warren natpmp_tcp_snat { 10.66.0.42 . 40001 }\n\
         delete element inet warren natpmp_tcp_live { 10.66.0.42 . 40001 . 203.0.113.1 . 60001 }\n"
    );
}

#[test]
fn absent_mapping_removes_what_exists_and_tolerates_what_does_not() {
    let s = render_absent_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC);
    let add = render_add_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC);
    let del = render_delete_mapping("warren", Proto::Udp, 60_001, ALICE, 40_001, PUBLIC);
    assert_eq!(s, format!("{add}{del}"));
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
    fail_next: Mutex<bool>,
    violations: Mutex<Vec<String>>,
}

impl KernelModel {
    fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn arm_failure(&self) {
        *self.fail_next.lock() = true;
    }

    fn scripts(&self) -> Vec<String> {
        self.scripts.lock().clone()
    }

    fn elements(&self) -> Elements {
        self.elements.lock().clone()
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
            if !set.ends_with("_dnat") && !set.ends_with("_snat") && !set.ends_with("_live") {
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
                        return Err(format!("File exists: {line}"));
                    }
                    Some(_) => {}
                    None => {
                        state.insert(slot, value);
                    }
                },
                "delete" => {
                    if state.remove(&slot).is_none() {
                        return Err(format!("No such file or directory: {line}"));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    /// Every DNAT element must have its SNAT and live twins, and every SNAT
    /// or live element its DNAT element: a mapping exists whole or not at all.
    fn lockstep_violations(state: &Elements) -> Vec<String> {
        let mut out = Vec::new();
        let mut dnat = Vec::new();
        for ((set, key), value) in state {
            if let Some(proto) = set.strip_suffix("_dnat") {
                let value = value.clone().unwrap_or_default();
                let (ip, port) = value.split_once(" . ").unwrap_or_default();
                dnat.push((
                    proto.to_string(),
                    key.clone(),
                    ip.to_string(),
                    port.to_string(),
                ));
            }
        }
        let mut expected = BTreeMap::new();
        for (proto, ext, ip, port) in &dnat {
            expected.insert(
                (format!("{proto}_snat"), format!("{ip} . {port}")),
                Some(format!("{PUBLIC} . {ext}")),
            );
            expected.insert(
                (
                    format!("{proto}_live"),
                    format!("{ip} . {port} . {PUBLIC} . {ext}"),
                ),
                None,
            );
        }
        let actual: Elements = state
            .iter()
            .filter(|((set, _), _)| !set.ends_with("_dnat"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if actual != expected {
            out.push(format!("expected {expected:?}, kernel holds {actual:?}"));
        }
        out
    }
}

impl NftExecutor for KernelModel {
    fn run_script(
        &self,
        script: &str,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        self.scripts.lock().push(script.to_string());
        let fail = std::mem::replace(&mut *self.fail_next.lock(), false);
        let result = if fail {
            // nft echoes the failing statement after the reason, as here.
            Err(format!(
                "nft exited with exit status: 1: Error: Could not process rule: simulated\n{}",
                script.lines().last().unwrap_or_default()
            ))
        } else {
            let mut state = self.elements.lock();
            let mut next = state.clone();
            match Self::apply(&mut next, script) {
                Ok(()) => {
                    let v = Self::lockstep_violations(&next);
                    self.violations.lock().extend(v);
                    *state = next;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        };
        async move { result }
    }
}

async fn backend(kernel: &Arc<KernelModel>) -> NftablesBackend<KernelModel> {
    NftablesBackend::with_bidirectional(Arc::clone(kernel), None, mapping())
        .await
        .expect("setup")
}

fn assert_lockstep(kernel: &KernelModel) {
    let v = kernel.violations.lock().clone();
    assert!(
        v.is_empty(),
        "a script left a mapping's DNAT, SNAT and live elements out of step: {v:#?}"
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

#[tokio::test]
async fn every_mapping_lifecycle_step_keeps_the_three_elements_in_lockstep() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();

    // allocate, refresh on the same port, refresh onto another port
    let a1 = b
        .allocate_at(ALICE, Proto::Udp, 40_001, 60_001, LONG, t0)
        .await
        .expect("allocate");
    b.allocate_at(ALICE, Proto::Udp, 40_001, 60_001, LONG, t0)
        .await
        .expect("refresh");
    let a2 = b
        .allocate_at(ALICE, Proto::Udp, 40_001, 60_002, LONG, t0)
        .await
        .expect("refresh onto another port");
    assert_ne!(a1.external_port, a2.external_port);
    // internal port 0 forwards to the external port, and so does the rewrite
    let z = b
        .allocate_at(BOB, Proto::Tcp, 0, 60_010, LIFETIME, t0)
        .await
        .expect("port 0");
    assert!(kernel.elements().contains_key(&(
        "natpmp_tcp_snat".to_string(),
        format!("{BOB} . {}", z.external_port)
    )));
    // expiry sweep: bob's lapses, a later allocate sweeps it
    b.allocate_at(
        BOB,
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
        "an expired mapping's rewrite must go with its DNAT element"
    );
    // explicit release and client release
    b.release(&a2).await.expect("release");
    assert!(
        b.release_by_client(BOB, 40_020, Proto::Udp)
            .await
            .expect("client release")
    );
    assert!(kernel.elements().is_empty(), "{:?}", kernel.elements());

    // restore reinstalls whole mappings
    let saved = vec![warrenguard_natpmp_server::Allocation {
        external_port: 60_030,
        internal_ip: ALICE,
        internal_port: 40_030,
        proto: Proto::Tcp,
        expires_at: Instant::now() + LIFETIME,
    }];
    assert_eq!(b.restore(saved).await.len(), 1);
    assert_eq!(kernel.elements().len(), 3);
    assert_lockstep(&kernel);
}

#[tokio::test]
async fn a_refresh_rewrites_the_mapping_in_one_transaction() {
    // Deleting then re-adding in two `nft` calls opens a window where the
    // guard sees no live mapping and drops the flow's packets.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    b.allocate_at(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME, t0)
        .await
        .expect("allocate");
    let before = kernel.scripts().len();
    b.allocate_at(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME, t0)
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
    assert_lockstep(&kernel);
}

#[tokio::test]
async fn a_failed_transaction_still_removes_the_mappings_it_evicted() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    b.allocate_at(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME, t0)
        .await
        .expect("allocate");
    kernel.arm_failure();
    let moved = b
        .allocate_at(ALICE, Proto::Udp, 40_001, 60_002, LIFETIME, t0)
        .await;
    assert!(moved.is_err(), "the add failed, so the request fails");
    assert!(
        kernel.elements().is_empty(),
        "the evicted mapping left the allocator, so its elements must leave the kernel \
         even though the transaction that carried the add failed: {:?}",
        kernel.elements()
    );
    assert_eq!(b.allocator().active_count(), 0);
    assert_lockstep(&kernel);
}

#[tokio::test]
async fn an_inner_socket_already_mapped_to_another_port_is_refused() {
    // One socket has one public endpoint. A port-0 mapping forwards E to the
    // socket bound on E, so a second mapping of that socket would ask the
    // rewrite to give it two sources.
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let t0 = Instant::now();
    let first = b
        .allocate_at(ALICE, Proto::Udp, 0, 60_001, LIFETIME, t0)
        .await
        .expect("port 0 mapping");
    let second = b
        .allocate_at(ALICE, Proto::Udp, first.external_port, 60_002, LIFETIME, t0)
        .await;
    assert!(second.is_err(), "the colliding mapping must be refused");
    assert_eq!(
        b.allocator().active_count(),
        1,
        "the refused one is not reserved"
    );
    assert_eq!(kernel.elements().len(), 3, "the first mapping is intact");
    assert_lockstep(&kernel);
}

#[tokio::test]
async fn a_failed_release_keeps_the_whole_mapping() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    let a = b
        .allocate(ALICE, Proto::Tcp, 40_001, 60_001, LIFETIME)
        .await
        .expect("allocate");
    kernel.arm_failure();
    let err = b.release(&a).await.expect_err("the delete failed");
    assert_eq!(b.allocator().active_count(), 1);
    assert_eq!(kernel.elements().len(), 3);
    assert_lockstep(&kernel);
    assert!(
        !err.to_string().contains(&ALICE.to_string()),
        "nft echoes the failing statement, which names the tunnel address bound to a \
         public port: only the reason may travel in an error, got {err}"
    );
}

#[tokio::test]
async fn a_failed_mapping_transaction_reports_no_tunnel_address() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    kernel.arm_failure();
    let err = b
        .allocate(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME)
        .await
        .expect_err("the transaction failed");
    assert!(!err.to_string().contains(&ALICE.to_string()), "{err}");
    assert!(!err.to_string().contains("60001"), "{err}");
}

#[tokio::test]
async fn liveness_refresh_restarts_the_gate_and_is_inert_without_the_feature() {
    let kernel = KernelModel::new();
    let b = backend(&kernel).await;
    b.refresh_liveness().await.expect("refresh");
    assert_eq!(
        kernel.scripts().last().map(String::as_str),
        Some(render_liveness_refresh("warren", Duration::from_secs(45)).as_str())
    );

    let plain_kernel = KernelModel::new();
    let plain = NftablesBackend::new(Arc::clone(&plain_kernel))
        .await
        .expect("setup");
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
        .allocate(ALICE, Proto::Udp, 40_001, 60_001, LIFETIME)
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
