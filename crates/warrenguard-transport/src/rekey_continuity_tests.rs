//! Rekey continuity under load: a real client against the real exit
//! termination loop over loopback QUIC, sequence-numbered IP packets paced in
//! both directions, and the session rotating its key underneath. A rotation
//! must be invisible to the traffic riding the session: nothing lost, nothing
//! duplicated, no stall.
//!
//! The exit writes the uplink to a fake TUN, which the test drains, and the
//! test injects the downlink into that TUN, which routes it to the session by
//! its assigned address: both directions cross every gate a production packet
//! crosses (anti-replay, the bound-key filter, the epoch switch).
//!
//! A load measurement, so it runs alone: in a debug build sharing the CPU with
//! the rest of the suite, the control run without any rotation already loses
//! packets to starved queues, which says nothing about rotations.
//!
//! ```sh
//! ./scripts/dev/cargo-test-nofw.sh test -p warrenguard-transport --features pq-hpke \
//!     --lib rekey_continuity -- --ignored --nocapture --test-threads 1
//! ```

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ed25519_dalek::{Signer, SigningKey};
use parking_lot::Mutex;
use quinn::Endpoint;
use warrenguard_multihop::{
    ExitId, RelayDescriptorSigned, relay_descriptor_signing_payload, test_support::pubkey_to_bytes,
};
use warrenguard_multihop_server::ip_pool::IpAllocator;
use warrenguard_multihop_server::multihop::{
    ExitTerminateCtx, SetupSource, derive_x25519_ikm_from_ed25519, derive_x25519_keypair,
    terminate_connection,
};
use warrenguard_transport_core::FakeTun;

use crate::multihop::{MultiHopClient, RekeyPolicy};

const OPERATIONAL: [u8; 32] = [0x42; 32];
const MAGIC: &[u8; 4] = b"RKCT";
const PAYLOAD_LEN: usize = 1000;
const FAR_HOST: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
const UP: u8 = 1;
const DOWN: u8 = 2;

/// Which HPKE session the client opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wire {
    V1,
    #[cfg(feature = "pq-hpke")]
    V2,
}

/// A real one-hop exit on loopback, its fake TUN exposed to the test.
struct Exit {
    relay: RelayDescriptorSigned,
    exit_id: ExitId,
    x25519_pub: [u8; 32],
    #[cfg_attr(not(feature = "pq-hpke"), allow(dead_code))]
    mlkem_ek: Vec<u8>,
    tun: FakeTun,
    _endpoint: Endpoint,
    accept: tokio::task::JoinHandle<()>,
}

impl Drop for Exit {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

fn spawn_exit(seed: u8) -> Exit {
    let tls_key = SigningKey::from_bytes(&[seed; 32]);
    let ikm = derive_x25519_ikm_from_ed25519(&tls_key);
    let (privkey, exit_pub) = derive_x25519_keypair(&ikm).expect("x25519");
    let exit_id = ExitId::from_bytes([seed; 16]);
    let tun = FakeTun::new();
    let pool = Arc::new(Mutex::new(
        IpAllocator::new(Ipv4Addr::new(10, 66, 0, 0), 24, Ipv4Addr::new(10, 66, 0, 1))
            .expect("pool"),
    ));
    let ctx = ExitTerminateCtx::new(privkey, exit_id, tun.clone(), None, None, pool, None, None);
    let (ctx, mlkem_ek) = {
        let (secret, ek) =
            warrenguard_multihop_server::multihop::derive_exit_xwing_from_identity(&tls_key)
                .expect("x-wing");
        (ctx.with_xwing_secret(Arc::new(secret)), ek)
    };
    let mut server_cfg = warrenguard_tls::make_server_config(
        &tls_key,
        warrenguard_tls::default_crypto_provider(),
        &[warrenguard_config::ALPN_H3],
    )
    .expect("server config");
    server_cfg.transport_config(
        warrenguard_transport_core::warren_transport_config_client_multihop_with_gso(false),
    );
    let endpoint =
        Endpoint::server(server_cfg, (Ipv4Addr::LOCALHOST, 0).into()).expect("server binds");
    let addr = endpoint.local_addr().expect("addr");
    let listen = endpoint.clone();
    let accept = tokio::spawn(async move {
        while let Some(incoming) = listen.accept().await {
            let ctx = ctx.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    terminate_connection(conn, SetupSource::AcceptFromConn, ctx).await;
                }
            });
        }
    });
    let relay_id = [seed; 16];
    let relay_pubkey = tls_key.verifying_key().to_bytes();
    let signature = SigningKey::from_bytes(&OPERATIONAL)
        .sign(&relay_descriptor_signing_payload(&relay_id, &relay_pubkey))
        .to_bytes();
    Exit {
        relay: RelayDescriptorSigned {
            relay_id,
            relay_ed25519_pubkey: relay_pubkey,
            endpoint: addr,
            endpoint_v6: None,
            cover_domain: None,
            tcp_fallback: false,
            signature,
        },
        exit_id,
        x25519_pub: pubkey_to_bytes(&exit_pub),
        mlkem_ek,
        tun,
        _endpoint: endpoint,
        accept,
    }
}

/// Dial `exit` with `policy`, run the dated setup (a bound session, as every
/// current client opens), and return the client and its inner address.
async fn connect(
    exit: &Exit,
    wire: Wire,
    policy: Option<RekeyPolicy>,
    overlap: Option<Duration>,
) -> (Arc<MultiHopClient>, Ipv4Addr) {
    let client_key = SigningKey::from_bytes(&[0x5C; 32]);
    let op = SigningKey::from_bytes(&OPERATIONAL).verifying_key();
    let bind: SocketAddr = (Ipv4Addr::LOCALHOST, 0).into();
    let cfg = warrenguard_transport_core::warren_transport_config_client_multihop_with_gso(false);
    let mut client = match wire {
        Wire::V1 => MultiHopClient::connect_with_transport_config(
            &exit.relay,
            exit.exit_id,
            &exit.x25519_pub,
            &op,
            &client_key,
            bind,
            cfg,
            None,
        )
        .await
        .expect("v1 dial"),
        #[cfg(feature = "pq-hpke")]
        Wire::V2 => MultiHopClient::connect_with_transport_config_pq(
            &exit.relay,
            exit.exit_id,
            &exit.x25519_pub,
            Some(&exit.mlkem_ek),
            warrenguard_multihop::KemSuite::XWing768,
            &op,
            &client_key,
            bind,
            cfg,
            None,
        )
        .await
        .expect("v2 dial"),
    };
    if let Some(policy) = policy {
        client.set_rekey_policy(policy);
    }
    if let Some(overlap) = overlap {
        client.set_overlap_for_test(overlap);
    }
    let client = Arc::new(client);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    client
        .setup_over_stream_dated(Some(&client_key), false, false, None, None, now)
        .await
        .expect("dated setup");
    let ip = client.assigned_ipv4().expect("assigned address");
    (client, ip)
}

/// A UDP/IPv4 packet carrying the probe magic, a direction and `seq`. The
/// exit does not check checksums, so none are computed.
fn probe_packet(src: Ipv4Addr, dst: Ipv4Addr, dir: u8, seq: u64) -> Vec<u8> {
    let total = 20 + 8 + PAYLOAD_LEN;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&u16::try_from(total).expect("fits").to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    p[20..22].copy_from_slice(&40_000u16.to_be_bytes());
    p[22..24].copy_from_slice(&40_001u16.to_be_bytes());
    p[24..26].copy_from_slice(&u16::try_from(8 + PAYLOAD_LEN).expect("fits").to_be_bytes());
    p[28..32].copy_from_slice(MAGIC);
    p[32] = dir;
    p[33..41].copy_from_slice(&seq.to_be_bytes());
    p
}

fn parse_probe(p: &[u8]) -> Option<(u8, u64)> {
    if p.len() < 41 || p[0] >> 4 != 4 || &p[28..32] != MAGIC {
        return None;
    }
    Some((p[32], u64::from_be_bytes(p[33..41].try_into().ok()?)))
}

/// What one direction of a run delivered.
#[derive(Debug, Default, Clone)]
struct Delivery {
    sent: u64,
    send_errors: u64,
    received: u64,
    lost: u64,
    duplicated: u64,
    reordered: u64,
    /// The longest time between two consecutive deliveries while the sender
    /// was running.
    longest_gap: Duration,
    /// Send time of every lost packet, relative to the start of the run.
    lost_at: Vec<Duration>,
}

#[derive(Default)]
struct Track {
    sent_at: BTreeMap<u64, Instant>,
    seen: BTreeMap<u64, u32>,
    max_seq: Option<u64>,
    reordered: u64,
    last_delivery: Option<Instant>,
    longest_gap: Duration,
}

impl Track {
    fn deliver(&mut self, seq: u64, at: Instant, sending: bool) {
        *self.seen.entry(seq).or_default() += 1;
        if self.max_seq.is_some_and(|m| seq < m) {
            self.reordered += 1;
        }
        self.max_seq = Some(self.max_seq.map_or(seq, |m| m.max(seq)));
        if sending && let Some(last) = self.last_delivery {
            self.longest_gap = self.longest_gap.max(at - last);
        }
        self.last_delivery = Some(at);
    }

    fn summary(&self, send_errors: u64, start: Instant) -> Delivery {
        let lost_at: Vec<Duration> = self
            .sent_at
            .iter()
            .filter(|(seq, _)| !self.seen.contains_key(seq))
            .map(|(_, at)| *at - start)
            .collect();
        Delivery {
            sent: self.sent_at.len() as u64,
            send_errors,
            received: self.seen.len() as u64,
            lost: lost_at.len() as u64,
            duplicated: self.seen.values().map(|n| u64::from(n - 1)).sum(),
            reordered: self.reordered,
            longest_gap: self.longest_gap,
            lost_at,
        }
    }
}

/// A finished run: both directions, and when each rotation happened.
#[derive(Debug)]
struct Run {
    up: Delivery,
    down: Delivery,
    rekeys: u64,
    rekey_at: Vec<Duration>,
    ack_timeouts: u64,
    replay_rejects: u64,
    recv_errors: BTreeMap<&'static str, u64>,
    closed: bool,
}

impl Run {
    /// The distance from each lost packet to the nearest rotation, for the
    /// report.
    fn loss_distance_to_rekey(d: &Delivery, rekey_at: &[Duration]) -> Vec<i64> {
        d.lost_at
            .iter()
            .map(|lost| {
                rekey_at
                    .iter()
                    .map(|r| {
                        i64::try_from(lost.as_millis()).unwrap_or(i64::MAX)
                            - i64::try_from(r.as_millis()).unwrap_or(i64::MAX)
                    })
                    .min_by_key(|d| d.abs())
                    .unwrap_or(i64::MAX)
            })
            .collect()
    }
}

/// Pace `pps` probe packets per second in each direction for `duration`,
/// then settle and count.
async fn run_load(
    exit: &Exit,
    client: &Arc<MultiHopClient>,
    ip: Ipv4Addr,
    pps: u32,
    duration: Duration,
) -> Run {
    let start = Instant::now();
    let sending = Arc::new(AtomicBool::new(true));
    let up = Arc::new(Mutex::new(Track::default()));
    let down = Arc::new(Mutex::new(Track::default()));

    let recv_errors: Arc<Mutex<BTreeMap<&'static str, u64>>> = Arc::default();
    // Downlink receiver: the client's own recv loop.
    let recv_task = {
        let recv_errors = Arc::clone(&recv_errors);
        let client = Arc::clone(client);
        let down = Arc::clone(&down);
        let sending = Arc::clone(&sending);
        tokio::spawn(async move {
            loop {
                match client.recv().await {
                    Ok(p) => {
                        if let Some((DOWN, seq)) = parse_probe(&p) {
                            down.lock().deliver(
                                seq,
                                Instant::now(),
                                sending.load(Ordering::Acquire),
                            );
                        }
                    }
                    Err(crate::multihop::MultiHopError::Recv(_)) => return,
                    Err(e) => {
                        let kind = match e {
                            crate::multihop::MultiHopError::Replay { epoch, seq } => {
                                println!(
                                    "replay reject: frame epoch {epoch} seq {seq}, client epoch {}",
                                    client.current_epoch()
                                );
                                "replay"
                            }
                            crate::multihop::MultiHopError::Session(_) => "session",
                            crate::multihop::MultiHopError::Decode(_) => "decode",
                            _ => "other",
                        };
                        *recv_errors.lock().entry(kind).or_insert(0u64) += 1;
                    }
                }
            }
        })
    };
    // Uplink collector: what the exit wrote to its TUN.
    let collect_task = {
        let tun = exit.tun.clone();
        let up = Arc::clone(&up);
        let sending = Arc::clone(&sending);
        tokio::spawn(async move {
            loop {
                let now = Instant::now();
                for p in tun.take_outbound() {
                    if let Some((UP, seq)) = parse_probe(&p) {
                        up.lock().deliver(seq, now, sending.load(Ordering::Acquire));
                    }
                }
                tokio::time::sleep(Duration::from_micros(500)).await;
            }
        })
    };

    let interval = Duration::from_secs_f64(1.0 / f64::from(pps));
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Burst);
    let mut seq = 0u64;
    let mut up_errors = 0u64;
    let mut rekey_at = Vec::new();
    let mut last_rekeys = client.metrics().rekey_count;
    while start.elapsed() < duration {
        tick.tick().await;
        let now = Instant::now();
        up.lock().sent_at.insert(seq, now);
        if client
            .send_packet(&probe_packet(ip, FAR_HOST, UP, seq))
            .is_err()
        {
            up_errors += 1;
        }
        down.lock().sent_at.insert(seq, now);
        exit.tun
            .inject_inbound(probe_packet(FAR_HOST, ip, DOWN, seq));
        seq += 1;
        let rekeys = client.metrics().rekey_count;
        if rekeys != last_rekeys {
            rekey_at.push(start.elapsed());
            last_rekeys = rekeys;
        }
    }
    sending.store(false, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(500)).await;
    recv_task.abort();
    collect_task.abort();
    let metrics = client.metrics();
    let up = up.lock().summary(up_errors, start);
    let down = down.lock().summary(0, start);
    Run {
        up,
        down,
        rekeys: metrics.rekey_count,
        rekey_at,
        ack_timeouts: metrics.rekey_ack_timeouts,
        replay_rejects: metrics.replay_rejects,
        recv_errors: recv_errors.lock().clone(),
        closed: client.close_reason_for_test().is_some(),
    }
}

fn report(label: &str, run: &Run) {
    let gap = |d: &Delivery| d.longest_gap.as_millis();
    println!(
        "{label}: rekeys={} ack_timeouts={} replay_rejects={} recv_errors={:?} closed={} | up sent={} recv={} lost={} dup={} reord={} gap_ms={} send_err={} | down sent={} recv={} lost={} dup={} reord={} gap_ms={}",
        run.rekeys,
        run.ack_timeouts,
        run.replay_rejects,
        run.recv_errors,
        run.closed,
        run.up.sent,
        run.up.received,
        run.up.lost,
        run.up.duplicated,
        run.up.reordered,
        gap(&run.up),
        run.up.send_errors,
        run.down.sent,
        run.down.received,
        run.down.lost,
        run.down.duplicated,
        run.down.reordered,
        gap(&run.down),
    );
    if run.up.lost > 0 {
        println!(
            "{label}: up lost, ms from nearest rekey: {:?}",
            Run::loss_distance_to_rekey(&run.up, &run.rekey_at)
        );
    }
    if run.down.lost > 0 {
        println!(
            "{label}: down lost, ms from nearest rekey: {:?}",
            Run::loss_distance_to_rekey(&run.down, &run.rekey_at)
        );
    }
}

/// The scenarios every wire must carry without a loss.
mod continuity {
    use super::*;

    const PPS: u32 = 2000;
    const RUN: Duration = Duration::from_secs(5);
    /// Short enough for many rotations in [`RUN`], long against a loopback
    /// round trip and a busy scheduler: replies the exit sealed under the
    /// previous epoch must have landed before it goes, as the 5 s default
    /// guarantees on a real path.
    const OVERLAP: Duration = Duration::from_millis(400);
    /// A delivery gap above this is a stall, not scheduling noise.
    const STALL: Duration = Duration::from_millis(500);

    fn policy(frames: u64) -> RekeyPolicy {
        RekeyPolicy {
            max_frames: frames,
            max_age: Duration::MAX,
        }
    }

    async fn scenario(label: &str, seed: u8, wire: Wire, frames: u64, lose: u32) -> Run {
        let label = &format!("{wire:?} {label}");
        let exit = spawn_exit(seed);
        let (client, ip) = connect(&exit, wire, Some(policy(frames)), Some(OVERLAP)).await;
        if lose > 0 {
            client.lose_next_rekey_bootstraps(lose);
        }
        let run = run_load(&exit, &client, ip, PPS, RUN).await;
        report(label, &run);
        for (dir, d) in [("uplink", &run.up), ("downlink", &run.down)] {
            assert_eq!(d.lost, 0, "{label}: {dir} lost packets at a rotation");
            assert_eq!(d.duplicated, 0, "{label}: {dir} duplicated packets");
            assert!(
                d.longest_gap < STALL,
                "{label}: {dir} stalled {:?}",
                d.longest_gap
            );
        }
        assert!(!run.closed, "{label}: the session closed");
        run
    }

    async fn every_scenario(wire: Wire, seed: u8) {
        let control = scenario("control", seed, wire, u64::MAX, 0).await;
        assert_eq!(control.rekeys, 0);
        let spaced = scenario("every 400 frames", seed + 1, wire, 400, 0).await;
        assert!(spaced.rekeys >= 5, "rotations: {}", spaced.rekeys);
        let back_to_back = scenario("back to back", seed + 2, wire, 1, 0).await;
        assert!(
            back_to_back.rekeys >= 5,
            "rotations: {}",
            back_to_back.rekeys
        );
        let lost = scenario("announcements lost", seed + 3, wire, 400, 3).await;
        assert!(lost.rekeys >= 3, "rotations: {}", lost.rekeys);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "load measurement, run alone (see the module doc)"]
    async fn a_rotation_is_invisible_to_the_traffic_v1() {
        every_scenario(Wire::V1, 0xC1).await;
    }

    #[cfg(feature = "pq-hpke")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "load measurement, run alone (see the module doc)"]
    async fn a_rotation_is_invisible_to_the_traffic_v2() {
        every_scenario(Wire::V2, 0xD1).await;
    }
}
