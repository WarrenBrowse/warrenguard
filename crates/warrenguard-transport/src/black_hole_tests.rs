//! What the outer connection's datagram budget does after a burst of losses
//! that quinn's black-hole detector reads as a path MTU drop.
//!
//! Every Warren client carries inner packets in QUIC datagrams of the outer
//! connection. When a few bursts of full-size packets are lost together (a
//! short outage, a congested queue), the detector cannot tell that from an
//! MTU drop: it resets the path MTU to its 1200-byte floor. The inner budget
//! then falls below what a QUIC peer inside the tunnel needs (1200 bytes of
//! UDP payload), and below the TUN MTU of a system VPN client. How long it
//! stays there is the transport config's business.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use quinn::{Connection, Endpoint};
use tokio::net::UdpSocket;
use warrenguard_wire::WarrenPubkey;

/// A UDP relay between a client and a server on loopback that, while
/// `blackout` is set, drops every datagram larger than [`SQUEEZE`] both ways:
/// a queue that overflows by bytes lets the small packets through and drops
/// the full-size ones, the pattern the detector reads as an MTU drop.
struct Outage {
    addr: SocketAddr,
    blackout: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Outage {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Above the 1200-byte floor, so the small packets and everything sent at
/// the floor after the verdict get through, and below 1326, the first size
/// the search probes after it, so the squeeze is what the detector sees and
/// the probes only meet a healthy path.
const SQUEEZE: usize = 1250;

/// The search's upper bound (quinn's default, kept by every Warren profile),
/// which a loopback path carries.
const SEARCH_CEILING: u16 = 1452;

async fn outage_relay(server: SocketAddr) -> Outage {
    let front = Arc::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("front"),
    );
    let back = Arc::new(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("back"),
    );
    let addr = front.local_addr().expect("addr");
    let blackout = Arc::new(AtomicBool::new(false));
    let task = {
        let blackout = Arc::clone(&blackout);
        tokio::spawn(async move {
            let mut client: Option<SocketAddr> = None;
            let mut a = vec![0u8; 65536];
            let mut b = vec![0u8; 65536];
            loop {
                tokio::select! {
                    Ok((n, from)) = front.recv_from(&mut a) => {
                        client = Some(from);
                        if n <= SQUEEZE || !blackout.load(Ordering::Acquire) {
                            let _ = back.send_to(&a[..n], server).await;
                        }
                    }
                    Ok((n, _)) = back.recv_from(&mut b) => {
                        if let Some(c) = client
                            && (n <= SQUEEZE || !blackout.load(Ordering::Acquire))
                        {
                            let _ = front.send_to(&b[..n], c).await;
                        }
                    }
                }
            }
        })
    };
    Outage {
        addr,
        blackout,
        task,
    }
}

struct Pair {
    client: Connection,
    _server: Connection,
    outage: Outage,
    _endpoints: (Endpoint, Endpoint),
}

/// A client on the multi-hop client profile and a server on the exit profile,
/// connected through an [`Outage`] relay.
async fn pair() -> Pair {
    let tls_key = SigningKey::from_bytes(&[0x5B; 32]);
    let mut server_cfg = warrenguard_tls::make_server_config(
        &tls_key,
        warrenguard_tls::default_crypto_provider(),
        &[warrenguard_config::ALPN_H3],
    )
    .expect("server config");
    server_cfg.transport_config(
        warrenguard_transport_core::warren_transport_config_exit_multihop_with_gso(false),
    );
    let server_ep =
        Endpoint::server(server_cfg, (Ipv4Addr::LOCALHOST, 0).into()).expect("server binds");
    let outage = outage_relay(server_ep.local_addr().expect("addr")).await;
    let accept = {
        let ep = server_ep.clone();
        tokio::spawn(async move {
            let conn = ep
                .accept()
                .await
                .expect("incoming")
                .await
                .expect("handshake");
            // Drain what the client sends, as an exit would.
            let reader = conn.clone();
            tokio::spawn(async move { while reader.read_datagram().await.is_ok() {} });
            conn
        })
    };
    let mut client_cfg = warrenguard_tls::make_client_config(
        warrenguard_tls::default_crypto_provider(),
        &[warrenguard_config::ALPN_H3],
    )
    .expect("client config");
    client_cfg.transport_config(
        warrenguard_transport_core::warren_transport_config_client_multihop_with_gso(false),
    );
    let mut client_ep = Endpoint::client((Ipv4Addr::LOCALHOST, 0).into()).expect("client binds");
    client_ep.set_default_client_config(client_cfg);
    let sni =
        warrenguard_tls::name::encode(WarrenPubkey::from_bytes(tls_key.verifying_key().to_bytes()));
    let client = client_ep
        .connect(outage.addr, &sni)
        .expect("connect")
        .await
        .expect("client handshake");
    let server = accept.await.expect("accept");
    Pair {
        client,
        _server: server,
        outage,
        _endpoints: (client_ep, server_ep),
    }
}

/// Keep the client sending full-size datagrams with a small one now and then,
/// as a bulk upload with its acknowledgements and control traffic does.
fn spawn_bulk_sender(conn: Connection) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_micros(500));
        let mut n = 0u32;
        loop {
            tick.tick().await;
            n = n.wrapping_add(1);
            if let Some(max) = conn.max_datagram_size() {
                let len = if n % 8 == 0 { 100 } else { max };
                let _ = conn.send_datagram(bytes::Bytes::from(vec![0x45u8; len]));
            }
        }
    })
}

async fn wait_for(deadline: Duration, mut ok: impl FnMut() -> bool) -> Option<Duration> {
    let start = Instant::now();
    while start.elapsed() < deadline {
        if ok() {
            return Some(start.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_datagram_budget_comes_back_within_seconds_of_a_false_black_hole() {
    let p = pair().await;
    let sender = spawn_bulk_sender(p.client.clone());
    // Let the first search finish, so the budget read below is the path's.
    let raised = wait_for(Duration::from_secs(20), || {
        p.client.stats().path.current_mtu >= SEARCH_CEILING
    })
    .await;
    assert!(
        raised.is_some(),
        "the MTU was never probed up to the ceiling"
    );
    let before = p.client.max_datagram_size().expect("datagrams");

    // Short squeezes, each one a burst of full-size packets lost while the
    // small ones get through: what the detector reads as an MTU drop.
    for _ in 0..10 {
        p.outage.blackout.store(true, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(100)).await;
        p.outage.blackout.store(false, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(300)).await;
        if p.client.stats().path.black_holes_detected > 0 {
            break;
        }
    }
    assert!(
        p.client.stats().path.black_holes_detected > 0,
        "the outages never read as a black hole"
    );
    let at_verdict = p.client.max_datagram_size().expect("datagrams");
    println!(
        "budget {before} before, {at_verdict} after the verdict (mtu {})",
        p.client.stats().path.current_mtu
    );

    // The path is healthy again: the budget must come back long before an
    // inner QUIC peer (whose path idle timeout can be a few seconds) or an
    // inner TCP connection gives up on the path.
    let back = wait_for(Duration::from_secs(10), || {
        p.client.max_datagram_size().unwrap_or(0) >= before
    })
    .await;
    sender.abort();
    println!("budget back after {back:?}");
    assert!(
        back.is_some_and(|d| d < Duration::from_secs(5)),
        "the datagram budget stayed at the floor: {back:?}"
    );
}

/// An inner IPv4/UDP packet of `len` bytes on the flow `sport -> 9`.
fn inner_udp(sport: u16, len: usize) -> Vec<u8> {
    let mut pkt = vec![0u8; len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&u16::try_from(len).expect("fits").to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&[10, 66, 0, 2]);
    pkt[16..20].copy_from_slice(&[198, 51, 100, 7]);
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&9u16.to_be_bytes());
    pkt[24..26].copy_from_slice(&u16::try_from(len - 20).expect("fits").to_be_bytes());
    pkt
}

/// A bonded leg as the supervisor builds one: a multi-hop client over `p`'s
/// connection.
fn leg(p: &Pair) -> Arc<crate::multihop::MultiHopClient> {
    let (_exit_priv, exit_pub) =
        warrenguard_multihop::test_support::derive_exit_keypair(&[0x99; 32]);
    Arc::new(
        crate::multihop::MultiHopClient::from_established_connection(
            p._endpoints.0.clone(),
            p.client.clone(),
            warrenguard_multihop::ExitId::from_bytes([0x5C; 16]),
            &warrenguard_multihop::test_support::pubkey_to_bytes(&exit_pub),
            None,
        )
        .expect("leg"),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bond_moves_a_full_size_packet_off_a_leg_whose_mtu_fell_since_its_last_routing_plan() {
    // A flow pinned to a leg that a black-hole verdict just shrank keeps
    // being sent there while the bond's cached plan says the leg can carry
    // it. The plan is refreshed every 256 uplink packets counted across the
    // whole bond, which a bond whose only traffic is that stalled flow (one
    // retransmission per timeout) does not reach for minutes: measured on a
    // real exit, an inner TCP upload sat at zero for 110 s.
    let healthy = pair().await;
    let shrinking = pair().await;
    for p in [&healthy, &shrinking] {
        let up = wait_for(Duration::from_secs(20), || {
            p.client.stats().path.current_mtu >= SEARCH_CEILING
        })
        .await;
        assert!(up.is_some(), "the MTU was never probed up to the ceiling");
    }
    let bond = crate::bundle::MultiHopBundle::new(vec![leg(&healthy), leg(&shrinking)]);
    // 1280 bytes: carried by a leg at the ceiling, not by one at the floor.
    let flow = (1000u16..)
        .find(|&port| {
            warrenguard_transport_core::flow_hash_5tuple(&inner_udp(port, 1280))
                .is_some_and(|h| h % 2 == 1)
        })
        .expect("a flow pinned to the second leg");
    bond.send(&inner_udp(flow, 1280))
        .await
        .expect("both legs carry it while both are healthy");

    let sender = spawn_bulk_sender(shrinking.client.clone());
    for _ in 0..10 {
        shrinking.outage.blackout.store(true, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(100)).await;
        shrinking.outage.blackout.store(false, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(300)).await;
        if shrinking.client.stats().path.black_holes_detected > 0 {
            break;
        }
    }
    sender.abort();
    assert!(
        shrinking.client.stats().path.black_holes_detected > 0,
        "the squeezes never read as a black hole"
    );
    assert!(
        shrinking.client.max_datagram_size().expect("datagrams") < 1280,
        "the shrunk leg can no longer carry the packet"
    );

    bond.send(&inner_udp(flow, 1280))
        .await
        .expect("the healthy leg carries what the shrunk one no longer can");
}

/// Squeeze `p` until its connection declares a black hole.
async fn squeeze_to_verdict(p: &Pair) {
    let sender = spawn_bulk_sender(p.client.clone());
    for _ in 0..10 {
        p.outage.blackout.store(true, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(100)).await;
        p.outage.blackout.store(false, Ordering::Release);
        tokio::time::sleep(Duration::from_millis(300)).await;
        if p.client.stats().path.black_holes_detected > 0 {
            break;
        }
    }
    sender.abort();
    assert!(
        p.client.stats().path.black_holes_detected > 0,
        "the squeezes never read as a black hole"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_one_leg_bond_publishes_its_live_budget_after_a_black_hole() {
    // Every supervised session is a bond, most of them of one leg: the
    // budget its pump clamps and reflects against must follow the leg down,
    // or the reflection names an MTU the inner stack ignores.
    let only = pair().await;
    let up = wait_for(Duration::from_secs(20), || {
        only.client.stats().path.current_mtu >= SEARCH_CEILING
    })
    .await;
    assert!(up.is_some(), "the MTU was never probed up to the ceiling");
    let only_leg = leg(&only);
    let bond = crate::bundle::MultiHopBundle::new(vec![Arc::clone(&only_leg)]);
    bond.send(&inner_udp(1000, 1280))
        .await
        .expect("a healthy leg carries it");
    squeeze_to_verdict(&only).await;
    assert!(only_leg.max_inner_payload() < 1280);

    let sent = bond.send(&inner_udp(1000, 1280)).await;
    assert!(
        matches!(
            sent,
            Err(crate::multihop::MultiHopError::Send(
                quinn::SendDatagramError::TooLarge
            ))
        ),
        "no leg carries it: {sent:?}"
    );
    assert_eq!(
        bond.max_inner_payload(),
        only_leg.max_inner_payload(),
        "the published budget is the leg's live one"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_packet_the_plan_already_knew_no_leg_carries_costs_no_replan() {
    let only = pair().await;
    let bond = crate::bundle::MultiHopBundle::new(vec![leg(&only)]);
    bond.send(&inner_udp(1000, 100))
        .await
        .expect("a small packet goes");
    // Wider than any datagram the path carries, at any MTU it may reach.
    for _ in 0..10 {
        let sent = bond.send(&inner_udp(1000, 1500)).await;
        assert!(
            matches!(
                sent,
                Err(crate::multihop::MultiHopError::Send(
                    quinn::SendDatagramError::TooLarge
                ))
            ),
            "{sent:?}"
        );
    }
    assert_eq!(
        bond.replans_for_test(),
        0,
        "a packet wider than every planned leg is not worth a lock on every leg"
    );
}

/// Seconds from the end of a `secs`-long squeeze to the datagram budget back
/// at its pre-squeeze value, under bulk traffic; `None` past `limit`. Also
/// returns the verdicts the squeeze produced.
async fn recovery_after_squeeze(secs: f64, limit: Duration) -> (Option<Duration>, u64) {
    let p = pair().await;
    let sender = spawn_bulk_sender(p.client.clone());
    let up = wait_for(Duration::from_secs(20), || {
        p.client.stats().path.current_mtu >= SEARCH_CEILING
    })
    .await;
    assert!(up.is_some(), "the MTU was never probed up to the ceiling");
    let before = p.client.max_datagram_size().expect("datagrams");
    p.outage.blackout.store(true, Ordering::Release);
    tokio::time::sleep(Duration::from_secs_f64(secs)).await;
    p.outage.blackout.store(false, Ordering::Release);
    let verdicts = p.client.stats().path.black_holes_detected;
    let back = wait_for(limit, || {
        p.client.max_datagram_size().unwrap_or(0) >= before
    })
    .await;
    sender.abort();
    (back, verdicts)
}

/// The squeeze lengths the bench measured (0.5, 5 and 30 s). Ignored by
/// default: real time, and the 5 s and 30 s cases depend on the quinn fork's
/// MTU search after a verdict (`black_hole_recovery`).
///
/// The bound is per case. While the squeeze lasts, the searches after the
/// verdict back off by doubling from the cooldown, so the wait in force when
/// the squeeze ends is at most the squeeze's length (and at most the search
/// interval); the budget is back one search after that wait, plus the cooldown
/// a verdict near the end may add. One second of slack covers the search
/// itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "real-time squeeze measurement, see the doc"]
async fn the_budget_comes_back_within_seconds_of_the_end_of_a_long_squeeze() {
    use warrenguard_transport_core::transport_config::{BLACK_HOLE_COOLDOWN, MTU_SEARCH_INTERVAL};
    let mut slow = Vec::new();
    for secs in [0.5, 5.0, 30.0] {
        let bound = Duration::from_secs_f64(secs).min(MTU_SEARCH_INTERVAL)
            + BLACK_HOLE_COOLDOWN
            + Duration::from_secs(1);
        let (back, verdicts) = recovery_after_squeeze(secs, Duration::from_secs(75)).await;
        println!(
            "squeeze {secs} s: verdicts {verdicts}, budget back {back:?} after its end, bound {bound:?}"
        );
        if verdicts > 0 && back.is_none_or(|d| d > bound) {
            slow.push((secs, back, bound));
        }
    }
    assert!(slow.is_empty(), "the budget stayed low: {slow:?}");
}
