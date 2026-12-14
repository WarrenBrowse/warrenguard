//! The per-address generation in the conntrack mark: what the engine writes
//! to the kernel, and how it keeps its own record in step with it. The
//! packet-level proof runs on a real kernel in the deployer's netns suite.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;

use parking_lot::Mutex;
use warrenguard_natpmp_server::generations::{
    AddressGenerations, GENERATION_MASK, GENERATION_TABLE, GenerationError, render_bump,
    render_generation_table,
};
use warrenguard_natpmp_server::nftables::NftExecutor;

#[derive(Default)]
struct Recorder {
    scripts: Mutex<Vec<String>>,
    fail_next: Mutex<u32>,
    fail_probe: Mutex<bool>,
}

impl Recorder {
    fn scripts(&self) -> Vec<String> {
        self.scripts.lock().clone()
    }
    fn fail_next(&self, n: u32) {
        *self.fail_next.lock() = n;
    }
}

impl NftExecutor for Recorder {
    fn run_script(
        &self,
        script: &str,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        let is_probe = script.lines().count() == 1 && script.starts_with("destroy element");
        let fail = if is_probe && *self.fail_probe.lock() {
            true
        } else {
            let mut n = self.fail_next.lock();
            if *n > 0 {
                *n -= 1;
                true
            } else {
                false
            }
        };
        self.scripts.lock().push(script.to_owned());
        async move { if fail { Err("refused".into()) } else { Ok(()) } }
    }
}

/// Every `address : generation` element of the map and every
/// `generation . address` element of the set, as the script writes them.
fn elements(script: &str) -> (HashMap<Ipv4Addr, u32>, HashMap<Ipv4Addr, u32>) {
    let mut map = HashMap::new();
    let mut live = HashMap::new();
    for line in script.lines() {
        let line = line.trim().trim_end_matches(',');
        if let Some((a, g)) = line.split_once(" : ") {
            if let (Ok(a), Ok(g)) = (
                a.parse(),
                u32::from_str_radix(g.trim_start_matches("0x"), 16),
            ) {
                map.insert(a, g);
            }
        } else if let Some((g, a)) = line.split_once(" . ")
            && let (Ok(a), Ok(g)) = (
                a.parse(),
                u32::from_str_radix(g.trim_start_matches("0x"), 16),
            )
        {
            live.insert(a, g);
        }
    }
    (map, live)
}

const NET: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 0);

#[tokio::test]
async fn install_writes_a_table_that_tracks_no_address_whatever_the_pool_size() {
    let runner = Arc::new(Recorder::default());
    let gens = AddressGenerations::install(Arc::clone(&runner), NET, 16)
        .await
        .expect("installs");
    let scripts = runner.scripts();
    assert_eq!(scripts.len(), 1, "the whole table is one transaction");
    assert!(
        !scripts[0].contains("elements"),
        "a /16 written whole is 131 068 elements, 2.3 s of `nft` on a 2-vCPU exit before it \
         admits anyone after a restart\n{}",
        scripts[0]
    );
    assert_eq!(gens.generation_of(Ipv4Addr::new(10, 66, 0, 7)).await, None);
}

#[tokio::test]
async fn the_first_bump_of_an_address_tracks_it_with_a_live_generation() {
    let runner = Arc::new(Recorder::default());
    let gens = AddressGenerations::install(Arc::clone(&runner), NET, 22)
        .await
        .unwrap();
    let addr = Ipv4Addr::new(10, 66, 3, 254);

    assert!(gens.bump(addr).await);

    let generation = gens.generation_of(addr).await.expect("tracked");
    assert!(generation != 0 && generation & !GENERATION_MASK == 0);
    let scripts = runner.scripts();
    assert_eq!(scripts.len(), 2, "install, then one transaction");
    assert_eq!(scripts[1], render_bump(addr, &[], generation));
    assert!(
        scripts[1].contains(&format!(
            "add element inet {GENERATION_TABLE} tracked {{ {addr} }}"
        )),
        "the guard checks only tracked addresses: an untracked young draw would keep its \
         previous holder's flows"
    );
}

#[tokio::test]
async fn install_refuses_a_pool_outside_slash_16_to_slash_30_and_writes_nothing() {
    for prefix_len in [15, 31] {
        let runner = Arc::new(Recorder::default());
        assert_eq!(
            AddressGenerations::install(Arc::clone(&runner), NET, prefix_len)
                .await
                .unwrap_err(),
            GenerationError::PoolPrefix { prefix_len }
        );
        assert!(runner.scripts().is_empty());
    }
}

#[tokio::test]
async fn install_refuses_a_pool_that_is_not_a_network_address_and_writes_nothing() {
    let runner = Arc::new(Recorder::default());
    assert_eq!(
        AddressGenerations::install(Arc::clone(&runner), Ipv4Addr::new(10, 66, 0, 1), 24)
            .await
            .unwrap_err(),
        GenerationError::NotNetworkAddress
    );
    assert!(runner.scripts().is_empty());
}

#[tokio::test]
async fn install_reports_a_refused_transaction() {
    let runner = Arc::new(Recorder::default());
    runner.fail_next(1);
    assert_eq!(
        AddressGenerations::install(Arc::clone(&runner), NET, 24)
            .await
            .unwrap_err(),
        GenerationError::Refused
    );
}

#[tokio::test]
async fn a_bump_replaces_the_address_generation_in_the_map_and_the_live_set_at_once() {
    let runner = Arc::new(Recorder::default());
    let gens = AddressGenerations::install(Arc::clone(&runner), NET, 24)
        .await
        .unwrap();
    let addr = Ipv4Addr::new(10, 66, 0, 7);
    assert!(gens.bump(addr).await);
    let old = gens.generation_of(addr).await.unwrap();
    assert!(gens.bump(addr).await);
    let new = gens.generation_of(addr).await.unwrap();
    assert_ne!(new, old, "the previous holder's flows no longer match");
    assert!(new != 0 && new & !GENERATION_MASK == 0);
    let scripts = runner.scripts();
    assert_eq!(scripts.len(), 3);
    assert_eq!(
        scripts[2],
        render_bump(addr, &[old], new),
        "one transaction"
    );
    assert_eq!(gens.stats().bumps_total, 2);
}

/// The generation every `add element ... live` line of `script` makes live.
fn made_live(script: &str) -> Vec<u32> {
    script
        .lines()
        .filter(|l| l.starts_with("add element") && l.contains(" live "))
        .filter_map(|l| l.split("{ ").nth(1)?.split(" . ").next())
        .filter_map(|g| u32::from_str_radix(g.trim_start_matches("0x"), 16).ok())
        .collect()
}

#[tokio::test]
async fn a_failed_bump_is_made_good_by_writing_the_table_again_with_a_fresh_generation() {
    let runner = Arc::new(Recorder::default());
    let gens = AddressGenerations::install(Arc::clone(&runner), NET, 24)
        .await
        .unwrap();
    let addr = Ipv4Addr::new(10, 66, 0, 9);
    let other = Ipv4Addr::new(10, 66, 0, 10);
    assert!(gens.bump(addr).await && gens.bump(other).await);
    let old = gens.generation_of(addr).await.unwrap();
    let kept = gens.generation_of(other).await.unwrap();
    runner.fail_next(1);
    assert!(
        gens.bump(addr).await,
        "a reload that removed the table fails the bump; the table written again ends the flows"
    );
    let scripts = runner.scripts();
    assert_eq!(
        scripts.len(),
        5,
        "install, two bumps, the failed bump, the table"
    );
    let attempted = made_live(&scripts[3]);
    let (map, live) = elements(&scripts[4]);
    assert_eq!(map, live);
    assert_eq!(map.len(), 2, "the tracked addresses only");
    let now = map[&addr];
    assert!(
        now != old && now != attempted[0],
        "neither the previous holder's generation nor the attempted one"
    );
    assert_eq!(gens.generation_of(addr).await, Some(now));
    assert_eq!(map[&other], kept, "a live holder's flows keep matching");
    assert_eq!(
        (
            gens.stats().bump_failures_total,
            gens.stats().reinstalls_total
        ),
        (1, 1)
    );
}

#[tokio::test]
async fn a_failed_bump_keeps_the_confirmed_generation_and_the_next_bump_withdraws_both() {
    let runner = Arc::new(Recorder::default());
    let gens = AddressGenerations::install(Arc::clone(&runner), NET, 24)
        .await
        .unwrap();
    let addr = Ipv4Addr::new(10, 66, 0, 9);
    assert!(gens.bump(addr).await);
    let old = gens.generation_of(addr).await.unwrap();
    runner.fail_next(2);
    assert!(
        !gens.bump(addr).await,
        "the caller treats the address as exposed"
    );
    assert_eq!(gens.generation_of(addr).await, Some(old));
    assert_eq!(gens.stats().bump_failures_total, 1);
    let attempted = made_live(&runner.scripts()[2]);
    assert_eq!(attempted.len(), 1);

    assert!(gens.bump(addr).await);
    let retry = runner.scripts()[4].clone();
    for withdrawn in [old, attempted[0]] {
        assert!(
            retry.contains(&format!(
                "destroy element inet {GENERATION_TABLE} live {{ {withdrawn:#010x} . {addr} }}"
            )),
            "a transaction that timed out may have applied: {retry}"
        );
    }
    let now = gens.generation_of(addr).await.unwrap();
    assert!(now != old && now != attempted[0]);
}

#[tokio::test]
async fn an_address_outside_the_pool_is_never_bumped() {
    let runner = Arc::new(Recorder::default());
    let gens = AddressGenerations::install(Arc::clone(&runner), NET, 24)
        .await
        .unwrap();
    assert!(!gens.bump(Ipv4Addr::new(10, 66, 1, 1)).await);
    assert!(!gens.bump(NET).await);
    assert_eq!(runner.scripts().len(), 1);
}

#[tokio::test]
async fn a_flushed_table_is_installed_again_with_the_generations_it_held() {
    let runner = Arc::new(Recorder::default());
    let gens = AddressGenerations::install(Arc::clone(&runner), NET, 24)
        .await
        .unwrap();
    let mut before = HashMap::new();
    for addr in [Ipv4Addr::new(10, 66, 0, 3), Ipv4Addr::new(10, 66, 0, 5)] {
        assert!(gens.bump(addr).await);
        before.insert(addr, gens.generation_of(addr).await.unwrap());
    }

    assert!(gens.reassert().await, "the table is in place");
    assert_eq!(
        runner.scripts().last().unwrap(),
        &format!("destroy element inet {GENERATION_TABLE} live {{ 0x00000000 . {NET} }}\n"),
        "a probe that makes nothing live: a withdrawn generation stays withdrawn"
    );
    assert_eq!(runner.scripts().len(), 4, "a probe, nothing rewritten");
    assert_eq!(gens.stats().reinstalls_total, 0);

    *runner.fail_probe.lock() = true;
    assert!(gens.reassert().await, "reinstalled");
    let scripts = runner.scripts();
    let (map, live) = elements(scripts.last().unwrap());
    assert_eq!(map, before, "a live holder's flows keep matching");
    assert_eq!(map, live);
    assert_eq!(gens.stats().reinstalls_total, 1);
}

#[tokio::test]
async fn a_table_written_again_gives_an_address_with_an_uncertain_bump_a_fresh_generation() {
    let runner = Arc::new(Recorder::default());
    let gens = AddressGenerations::install(Arc::clone(&runner), NET, 24)
        .await
        .unwrap();
    let addr = Ipv4Addr::new(10, 66, 0, 4);
    assert!(gens.bump(addr).await);
    let old = gens.generation_of(addr).await.unwrap();
    runner.fail_next(2);
    assert!(!gens.bump(addr).await);
    let attempted = made_live(&runner.scripts()[2])[0];

    *runner.fail_probe.lock() = true;
    assert!(gens.reassert().await);
    let (map, _) = elements(runner.scripts().last().unwrap());
    assert!(
        map[&addr] != old && map[&addr] != attempted,
        "the kernel may hold either: the previous holder's, or the one its flows never had"
    );
    assert_eq!(gens.generation_of(addr).await, Some(map[&addr]));
}

#[test]
fn the_table_marks_each_new_flow_with_its_tunnel_address_generation_and_drops_any_other() {
    let script = render_generation_table(
        NET,
        24,
        [(Ipv4Addr::new(10, 66, 0, 1), 0x00ab_cdef)].into_iter(),
    );
    for rule in [
        "ct state new ct mark 0x00000000 ip saddr 10.66.0.0/24 ct mark set ip saddr map @gen_of",
        "ct state new ct mark 0x00000000 ip daddr 10.66.0.0/24 ct mark set ip daddr map @gen_of",
        "ct original ip saddr @tracked ct mark and 0xf0ffffff . ct original ip saddr != @live drop",
        "ct original ip saddr != 10.66.0.0/24 ct reply ip saddr @tracked ct mark and 0xf0ffffff . ct reply ip saddr != @live drop",
        "10.66.0.1,",
    ] {
        assert!(script.contains(rule), "missing rule: {rule}\n{script}");
    }
    assert!(
        !script.contains("ct state new ip"),
        "an unreplied UDP flow is `new` at every packet: a write on a marked flow would erase \
         its forward flags and its dead mark\n{script}"
    );
    let daddr = script.find("ip daddr 10.66.0.0/24 ct mark set").unwrap();
    let saddr = script.find("ip saddr 10.66.0.0/24 ct mark set").unwrap();
    assert!(
        saddr < daddr,
        "a hairpin takes its caller's generation, the first write"
    );
    assert!(script.contains(&format!("table inet {GENERATION_TABLE}")));
    assert!(
        script.contains("priority dstnat + 5"),
        "after the forward's DNAT, before its flags"
    );
    assert!(
        script.trim_end().ends_with(&format!(
            "destroy element inet {GENERATION_TABLE} live {{ 0x00000000 . 10.66.0.0 }}"
        )),
        "a kernel that cannot destroy an element refuses the table, not a later bump"
    );
}

#[test]
fn a_bump_is_one_transaction_on_the_map_and_the_set() {
    let addr = Ipv4Addr::new(10, 66, 0, 4);
    assert_eq!(
        render_bump(addr, &[0x11, 0x33], 0x22),
        format!(
            "destroy element inet {t} live {{ 0x00000011 . 10.66.0.4 }}\n\
             destroy element inet {t} live {{ 0x00000033 . 10.66.0.4 }}\n\
             destroy element inet {t} gen_of {{ 10.66.0.4 }}\n\
             add element inet {t} gen_of {{ 10.66.0.4 : 0x00000022 }}\n\
             add element inet {t} live {{ 0x00000022 . 10.66.0.4 }}\n\
             add element inet {t} tracked {{ 10.66.0.4 }}\n",
            t = GENERATION_TABLE
        )
    );
}
