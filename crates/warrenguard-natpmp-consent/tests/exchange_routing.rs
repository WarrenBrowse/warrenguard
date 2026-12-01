//! How an exchange travels the datapath: it belongs to one session and one
//! exit, it wakes a parked reader, it is bounded in size, its answers (and
//! their late duplicates) never reach the host, and a second exchange on the
//! same port waits for the first.

mod common;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::time::Duration;

use common::*;
use warrenguard_natpmp_consent::{ConsentPath, TunnelSession};
use warrenguard_transport_core::{FakeTun, PacketDevice};

fn session() -> TunnelSession {
    TunnelSession::new(TUNNEL_IP, GATEWAY, 16)
}

fn peer(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(PEER, port)
}

#[tokio::test]
async fn a_request_of_a_finished_session_never_leaves_on_the_next_one() {
    let (path, _obs) = ConsentPath::new();
    path.session_up(session());
    let tun = FakeTun::new();
    let device = path.wrap(tun.clone());
    let transport = path.transport();
    let mut flow = transport.open(47_001).await.expect("open");

    // The session ends and a new one starts before the old exchange sends.
    path.session_down();
    path.session_up(session());
    let sent = flow.send(b"\x00\x01late request").await;

    assert!(
        sent.is_err(),
        "an exchange of an ended session must not send"
    );
    tun.inject_inbound(udp(from_tunnel(40_000), peer(443), b"host"));
    let first = device.recv().await.expect("uplink");
    assert_eq!(
        parse_udp(&first).map(|(src, _, _)| src),
        Some(from_tunnel(40_000)),
        "nothing of the old session may be queued for the new one"
    );
}

#[tokio::test]
async fn an_exit_change_drops_the_queued_requests_and_the_exchanges_in_flight() {
    let (path, _obs) = ConsentPath::new();
    path.session_up(session());
    let tun = FakeTun::new();
    let device = path.wrap(tun.clone());
    let transport = path.transport();
    let mut queued = transport.open(47_001).await.expect("open");
    queued
        .send(b"\x00\x01for the old exit")
        .await
        .expect("queued");
    let mut waiting = transport.open(47_002).await.expect("open");

    path.exit_changed();

    let mut buf = [0u8; 64];
    let ended = tokio::time::timeout(Duration::from_secs(1), waiting.recv(&mut buf))
        .await
        .expect("an exchange in flight across an exit change must end, not hang");
    assert!(ended.is_err());
    tun.inject_inbound(udp(from_tunnel(40_000), peer(443), b"host"));
    let first = device.recv().await.expect("uplink");
    assert_eq!(
        parse_udp(&first).map(|(src, _, _)| src),
        Some(from_tunnel(40_000)),
        "a request queued for the old exit must not reach the new one"
    );

    // Nor may it ride out behind the new exit's first request.
    drop(queued);
    let mut fresh = transport.open(47_003).await.expect("open");
    fresh
        .send(b"\x00\x01for the new exit")
        .await
        .expect("queued");
    let next = device.recv().await.expect("uplink");
    assert_eq!(
        parse_udp(&next).map(|(src, _, _)| src),
        Some(from_tunnel(47_003)),
        "the old exit's request must be gone, not merely hidden"
    );
}

#[tokio::test]
async fn a_reader_parked_before_the_session_came_up_sees_the_first_injection() {
    let (path, _obs) = ConsentPath::new();
    let device = Arc::new(path.wrap(FakeTun::new()));
    let reader = {
        let device = Arc::clone(&device);
        tokio::spawn(async move { device.recv().await })
    };
    tokio::task::yield_now().await;

    path.session_up(session());
    let transport = path.transport();
    let mut flow = transport.open(47_001).await.expect("open");
    flow.send(b"\x00\x01request").await.expect("queued");

    let packet = tokio::time::timeout(Duration::from_secs(1), reader)
        .await
        .expect("a pump parked while the tunnel was down must still see the injection")
        .expect("task")
        .expect("recv");
    assert_eq!(
        parse_udp(&packet).map(|(s, _, _)| s),
        Some(from_tunnel(47_001))
    );
}

#[tokio::test]
async fn an_injection_wakes_a_reader_parked_in_recv_batch_into() {
    let (path, _obs) = ConsentPath::new();
    path.session_up(session());
    let device = Arc::new(path.wrap(FakeTun::new()));
    let reader = {
        let device = Arc::clone(&device);
        tokio::spawn(async move {
            let mut bufs: Vec<Vec<u8>> = (0..8).map(|_| Vec::with_capacity(1500)).collect();
            let n = device.recv_batch_into(&mut bufs).await;
            n.map(|n| bufs[..n].to_vec())
        })
    };
    tokio::task::yield_now().await;

    let transport = path.transport();
    let mut flow = transport.open(47_001).await.expect("open");
    flow.send(b"\x00\x01request").await.expect("queued");

    let packets = tokio::time::timeout(Duration::from_secs(1), reader)
        .await
        .expect("the pump's batched read must wake for an injection")
        .expect("task")
        .expect("recv");
    assert_eq!(packets.len(), 1);
    assert_eq!(
        parse_udp(&packets[0]).map(|(s, _, _)| s),
        Some(from_tunnel(47_001))
    );
}

#[tokio::test]
async fn an_oversized_datagram_is_refused_rather_than_panicking() {
    let (path, _obs) = ConsentPath::new();
    path.session_up(session());
    let transport = path.transport();
    let mut flow = transport.open(47_001).await.expect("open");
    let sent = flow.send(&vec![0u8; 70_000]).await;
    assert_eq!(
        sent.map_err(|e| e.kind()),
        Err(std::io::ErrorKind::InvalidInput)
    );
}

#[tokio::test]
async fn a_batch_reports_what_the_inner_device_wrote() {
    let (path, _obs) = ConsentPath::new();
    path.session_up(session());
    let tun = FakeTun::new();
    let device = path.wrap(tun.clone());
    let transport = path.transport();
    let _flow = transport.open(47_001).await.expect("open");

    let host = udp(peer(443), from_tunnel(47_001), b"host");
    let answer = udp(gateway_natpmp(), from_tunnel(47_001), b"answer");
    let mut batch = vec![host.clone(), answer.clone(), host.clone()];
    let written = device.send_batch(&mut batch).await.expect("send_batch");
    assert_eq!(
        written, 2,
        "the answer taken out was not written to the device"
    );

    let mut bytes_batch = vec![bytes::Bytes::from(host.clone()), bytes::Bytes::from(answer)];
    let written = device
        .send_batch_bytes(&mut bytes_batch)
        .await
        .expect("send_batch_bytes");
    assert_eq!(written, 1);
    assert_eq!(tun.take_outbound(), vec![host.clone(), host.clone(), host]);
}

#[tokio::test(start_paused = true)]
async fn a_late_duplicate_answer_is_kept_from_the_application_for_a_short_while() {
    let (path, _obs) = ConsentPath::new();
    path.session_up(session());
    let tun = FakeTun::new();
    let device = path.wrap(tun.clone());
    let transport = path.transport();
    let flow = transport.open(47_001).await.expect("open");
    drop(flow);

    let late = udp(gateway_natpmp(), from_tunnel(47_001), b"duplicate");
    device.send(&late).await.expect("send");
    assert!(
        tun.take_outbound().is_empty(),
        "a duplicate answer right after the exchange must not reach the application's socket"
    );
    tokio::time::sleep(Duration::from_secs(10)).await;
    device.send(&late).await.expect("send");
    assert_eq!(
        tun.take_outbound(),
        vec![late],
        "the tombstone is short-lived"
    );
}

#[tokio::test]
async fn the_session_carries_its_own_pool_prefix() {
    let (path, mut observations) = ConsentPath::new();
    path.session_up(TunnelSession::new(TUNNEL_IP, GATEWAY, 24));
    path.set_observing(true);
    let tun = FakeTun::new();
    let device = path.wrap(tun.clone());

    // Outside the session's /24, inside the 10.66/16 the engine defaults to.
    let elsewhere = SocketAddrV4::new(Ipv4Addr::new(10, 66, 200, 1), 9000);
    tun.inject_inbound(udp(from_tunnel(47_001), elsewhere, b"x"));
    device.recv().await.expect("uplink");
    assert_eq!(observations.try_next().map(|p| p.get()), Some(47_001));
}

#[tokio::test]
async fn an_answer_with_ip_options_is_recognised() {
    let (path, _obs) = ConsentPath::new();
    path.session_up(session());
    let tun = FakeTun::new();
    let device = path.wrap(tun.clone());
    let transport = path.transport();
    let _flow = transport.open(47_001).await.expect("open");

    let plain = udp(gateway_natpmp(), from_tunnel(47_001), b"answer");
    let mut with_options = plain[..20].to_vec();
    with_options[0] = 0x46;
    with_options.extend_from_slice(&[1, 1, 1, 0]);
    with_options.extend_from_slice(&plain[20..]);
    let total = u16::try_from(with_options.len()).unwrap_or(0);
    with_options[2..4].copy_from_slice(&total.to_be_bytes());
    device.send(&with_options).await.expect("send");
    assert!(
        tun.take_outbound().is_empty(),
        "IHL 6 still names the same UDP header"
    );
}

#[tokio::test]
async fn a_first_fragment_is_never_taken_as_an_answer() {
    let (path, _obs) = ConsentPath::new();
    path.session_up(session());
    let tun = FakeTun::new();
    let device = path.wrap(tun.clone());
    let transport = path.transport();
    let _flow = transport.open(47_001).await.expect("open");

    let mut fragment = udp(gateway_natpmp(), from_tunnel(47_001), b"partial");
    fragment[6] |= 0x20;
    device.send(&fragment).await.expect("send");
    assert_eq!(
        tun.take_outbound(),
        vec![fragment],
        "an incomplete answer is not ours to read"
    );
}

#[tokio::test(start_paused = true)]
async fn a_new_exchange_waits_for_the_previous_one_on_its_port_to_end() {
    let (path, _obs) = ConsentPath::new();
    path.session_up(session());
    let transport = path.transport();
    let first = transport.open(47_001).await.expect("open");
    let ender = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(first);
    });

    let second = transport.open(47_001).await;

    assert!(
        second.is_ok(),
        "a delete and the next map of one port must queue behind each other, not fail"
    );
    ender.await.expect("ender");
}

// The transport's epoch tells a refresh loop that its requests now reach
// another exit, so a pair started on the old one starts over.
#[tokio::test]
async fn the_transport_epoch_moves_on_an_exit_change_and_nowhere_else() {
    let (path, _observations) = ConsentPath::new();
    path.session_up(session());
    let transport = path.transport();
    let before = transport.epoch();
    let _flow = transport.open(47_001).await.expect("open");
    assert_eq!(transport.epoch(), before, "an exchange does not move it");
    path.exit_changed();
    assert_ne!(transport.epoch(), before, "an exit change does");
}
