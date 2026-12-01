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
