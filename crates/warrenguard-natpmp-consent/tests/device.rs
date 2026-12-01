//! The datapath half: the device decorator and the in-tunnel transport.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use warrenguard_natpmp_client::request_map_via;
use warrenguard_natpmp_consent::{ConsentPath, LocalPort, TunnelSession};
use warrenguard_natpmp_protocol::{
    MapProto, Request, Response, ResultCode, credential_trailer, parse_request, serialize_response,
};
use warrenguard_transport_core::{FakeTun, PacketDevice};

fn session() -> TunnelSession {
    TunnelSession::new(TUNNEL_IP, GATEWAY, 16)
}

fn grant_for(request_payload: &[u8], external_port: u16) -> Vec<u8> {
    let Ok(Request::Map {
        proto,
        internal_port,
        ..
    }) = parse_request(request_payload)
    else {
        panic!("the injected payload is a NAT-PMP Map request");
    };
    serialize_response(&Response::Map {
        proto,
        result_code: ResultCode::Success,
        epoch_secs: 7,
        internal_port,
        external_port,
        lifetime_secs: 3600,
        rate_limit: None,
    })
}

#[tokio::test]
async fn with_no_session_every_packet_passes_byte_identical_both_ways() {
    let (path, _observations) = ConsentPath::new();
    path.set_observing(true);
    let tun = FakeTun::new();
    let device = path.wrap(tun.clone());

    let up = udp(from_tunnel(47_001), SocketAddrV4Ext::peer(9), b"up");
    let down = udp(gateway_natpmp(), from_tunnel(47_001), b"down");
    tun.inject_inbound(up.clone());
    assert_eq!(device.recv().await.expect("uplink"), up);
    device.send(&down).await.expect("downlink");
    assert_eq!(
        tun.take_outbound(),
        vec![down],
        "a gateway datagram with no session must reach the host untouched"
    );
    assert_eq!(
        path.counters().observed,
        0,
        "nothing is observed without a session"
    );
}

#[tokio::test]
async fn an_exchange_leaves_from_the_mapped_port_inside_the_tunnel_and_its_answer_is_taken_out() {
    let (path, _observations) = ConsentPath::new();
    path.session_up(session());
    let tun = FakeTun::new();
    let device = Arc::new(path.wrap(tun.clone()));
    let transport = path.transport();

    let pump = {
        let device = Arc::clone(&device);
        tokio::spawn(async move {
            let request = device.recv().await.expect("the injected request");
            let (source, dest, payload) = parse_udp(&request).expect("an IPv4/UDP packet");
            let reply = udp(gateway_natpmp(), source, &grant_for(&payload, 50_100));
            device.send(&reply).await.expect("downlink");
            (source, dest, payload)
        })
    };

    let mapping = request_map_via(
        transport.as_ref(),
        MapProto::Udp,
        47_001,
        0,
        3600,
        3,
        Some(b"envelope".as_slice()),
    )
    .await
    .expect("the answer taken out of the downlink completes the exchange");
    let (source, dest, payload) = pump.await.expect("pump");

    assert_eq!(
        source,
        from_tunnel(47_001),
        "the request must leave from the tunnel address AND the mapped port: that is the consent"
    );
    assert_eq!(dest, gateway_natpmp());
    assert_eq!(credential_trailer(&payload), Some(b"envelope".as_slice()));
    assert_eq!(mapping.external_port, 50_100);
    assert!(
        tun.take_outbound().is_empty(),
        "the gateway's answer to our own request must never reach the host's socket"
    );
}

#[tokio::test(start_paused = true)]
async fn a_gateway_datagram_passes_untouched_unless_an_exchange_for_that_exact_port_is_in_flight() {
    let (path, _observations) = ConsentPath::new();
    path.session_up(session());
    let tun = FakeTun::new();
    let device = path.wrap(tun.clone());
    let transport = path.transport();

    let for_port = |port: u16| udp(gateway_natpmp(), from_tunnel(port), b"answer");
    // Nothing in flight: an answer for 47_001 belongs to the host.
    device.send(&for_port(47_001)).await.expect("send");
    assert_eq!(
        tun.take_outbound().len(),
        1,
        "no exchange in flight, nothing consumed"
    );

    let flow = transport.open(47_001).await.expect("open a flow");
    let not_ours = [
        ("another port", for_port(47_002)),
        (
            "another gateway port",
            udp(
                SocketAddrV4Ext::gateway_port(5350),
                from_tunnel(47_001),
                b"x",
            ),
        ),
        (
            "another tunnel address",
            udp(
                gateway_natpmp(),
                std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(10, 66, 3, 8), 47_001),
                b"x",
            ),
        ),
        (
            "another source",
            udp(SocketAddrV4Ext::peer(5351), from_tunnel(47_001), b"x"),
        ),
    ];
    for (what, packet) in not_ours {
        device.send(&packet).await.expect("send");
        assert_eq!(
            tun.take_outbound(),
            vec![packet],
            "{what}: must pass to the host byte-identical"
        );
    }
    device.send(&for_port(47_001)).await.expect("send");
    assert!(
        tun.take_outbound().is_empty(),
        "the answer for the port in flight is taken out"
    );

    drop(flow);
    tokio::time::sleep(Duration::from_secs(3)).await;
    device.send(&for_port(47_001)).await.expect("send");
    assert_eq!(
        tun.take_outbound().len(),
        1,
        "once the exchange and its tombstone are over, the port's datagrams go to the host"
    );
}

#[tokio::test]
async fn the_first_udp_packet_from_a_new_source_port_of_the_tunnel_address_is_reported_once() {
    let (path, mut observations) = ConsentPath::new();
    path.session_up(session());
    path.set_observing(true);
    let tun = FakeTun::new();
    let device = path.wrap(tun.clone());

    let packets = [
        udp(from_tunnel(47_001), SocketAddrV4Ext::peer(443), b"a"),
        udp(from_tunnel(47_001), SocketAddrV4Ext::peer(444), b"b"),
        tcp(from_tunnel(47_002), SocketAddrV4Ext::peer(443)),
        udp(
            std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(10, 66, 3, 8), 47_003),
            SocketAddrV4Ext::peer(443),
            b"c",
        ),
        udp(from_tunnel(47_004), SocketAddrV4Ext::peer(53), b"dns"),
        udp(from_tunnel(47_005), gateway_natpmp(), b"to the gateway"),
        udp(from_tunnel(0), SocketAddrV4Ext::peer(443), b"port zero"),
        udp(from_tunnel(47_006), SocketAddrV4Ext::peer(443), b"d"),
    ];
    for packet in &packets {
        tun.inject_inbound(packet.clone());
        assert_eq!(
            &device.recv().await.expect("uplink"),
            packet,
            "observation never alters a packet"
        );
    }

    let mut reported = Vec::new();
    while let Some(port) = observations.try_next() {
        reported.push(port.get());
    }
    assert_eq!(
        reported,
        vec![47_001, 47_006],
        "only UDP from the session's own address, to the outside, from a nonzero port, once"
    );
}

#[tokio::test]
async fn a_full_observation_queue_drops_the_report_and_never_blocks_the_datapath() {
    let (path, mut observations) = ConsentPath::new();
    path.session_up(session());
    path.set_observing(true);
    let tun = FakeTun::new();
    let device = path.wrap(tun.clone());

    let ports: Vec<u16> = (40_000
        ..40_000 + 4 * u16::try_from(ConsentPath::OBSERVATION_CAPACITY).unwrap_or(64))
        .collect();
    for &port in &ports {
        tun.inject_inbound(udp(from_tunnel(port), SocketAddrV4Ext::peer(443), b"x"));
        tokio::time::timeout(Duration::from_secs(1), device.recv())
            .await
            .expect("the datapath must never wait on the observer")
            .expect("uplink");
    }
    let mut kept = 0;
    while observations.try_next().is_some() {
        kept += 1;
    }
    assert_eq!(kept, ConsentPath::OBSERVATION_CAPACITY);
    assert_eq!(
        path.counters().observations_dropped,
        u64::try_from(ports.len() - kept).unwrap_or(0)
    );

    // A dropped report is not lost for good: the port's next packet reports.
    let dropped = *ports.last().unwrap_or(&0);
    tun.inject_inbound(udp(from_tunnel(dropped), SocketAddrV4Ext::peer(443), b"x"));
    device.recv().await.expect("uplink");
    assert_eq!(observations.try_next().map(LocalPort::get), Some(dropped));
}

#[tokio::test]
async fn an_injected_request_wakes_a_reader_waiting_on_an_idle_device() {
    let (path, _observations) = ConsentPath::new();
    path.session_up(session());
    let tun = FakeTun::new();
    let device = Arc::new(path.wrap(tun));
    let reader = {
        let device = Arc::clone(&device);
        tokio::spawn(async move { device.recv().await })
    };
    tokio::task::yield_now().await;

    let transport = path.transport();
    let mut flow = transport.open(47_001).await.expect("open");
    flow.send(b"\x00\x01request")
        .await
        .expect("queued for the uplink");

    let packet = tokio::time::timeout(Duration::from_secs(1), reader)
        .await
        .expect("an idle device must not hold an injected request back")
        .expect("task")
        .expect("recv");
    let (source, _, payload) = parse_udp(&packet).expect("udp");
    assert_eq!(source, from_tunnel(47_001));
    assert_eq!(payload, b"\x00\x01request");
}

#[tokio::test]
async fn the_tunnel_going_down_fails_open_exchanges_and_refuses_new_ones() {
    let (path, _observations) = ConsentPath::new();
    path.session_up(session());
    let transport = path.transport();
    let mut flow = transport.open(47_001).await.expect("open");

    path.session_down();

    let mut buf = [0u8; 64];
    let ended = tokio::time::timeout(Duration::from_secs(1), flow.recv(&mut buf))
        .await
        .expect("an exchange in flight when the tunnel drops must fail, not hang");
    assert!(ended.is_err());
    assert!(flow.send(b"late").await.is_err());
    assert!(
        transport.open(47_002).await.is_err(),
        "no exchange can start without a tunnel"
    );
}

#[tokio::test]
async fn port_zero_and_a_port_already_in_flight_cannot_open_an_exchange() {
    let (path, _observations) = ConsentPath::new();
    path.session_up(session());
    let transport = path.transport();
    assert!(transport.open(0).await.is_err(), "port 0 names no socket");
    let _flow = transport.open(47_001).await.expect("open");
    assert!(
        transport.open(47_001).await.is_err(),
        "two exchanges for one port would steal each other's answers"
    );
}

/// Short-hands for addresses outside the tunnel.
struct SocketAddrV4Ext;

impl SocketAddrV4Ext {
    fn peer(port: u16) -> std::net::SocketAddrV4 {
        std::net::SocketAddrV4::new(PEER, port)
    }

    fn gateway_port(port: u16) -> std::net::SocketAddrV4 {
        std::net::SocketAddrV4::new(GATEWAY, port)
    }
}
