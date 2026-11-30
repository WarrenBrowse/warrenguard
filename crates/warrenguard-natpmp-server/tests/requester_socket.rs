//! The server hands the backend the socket a Map request came from, so a
//! backend can tell a requester that holds the socket it maps from one asking
//! on another socket's behalf. No wire change: the source address and port of
//! the request datagram are all it reads.

use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::net::UdpSocket;
use warrenguard_natpmp_server::protocol::RateLimitInfo;
use warrenguard_natpmp_server::server::{Server, SourceFilter};
use warrenguard_natpmp_server::stub_backend::StubBackend;
use warrenguard_natpmp_server::{Allocation, NatPmpError, PortForwardingBackend, Proto};

const TIMEOUT: Duration = Duration::from_secs(2);
const PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 42);

/// Records the requester of every Map request and grants it.
#[derive(Default)]
struct Recording {
    requesters: Mutex<Vec<SocketAddrV4>>,
}

impl PortForwardingBackend for Recording {
    async fn allocate(
        &self,
        _client_ip: Ipv4Addr,
        _proto: Proto,
        _internal_port: u16,
        _suggested: u16,
        _lifetime: Duration,
    ) -> Result<Allocation, NatPmpError> {
        Err(NatPmpError::Backend(
            "the server must name the requester".into(),
        ))
    }

    fn allocate_from(
        &self,
        requester: SocketAddrV4,
        proto: Proto,
        internal_port: u16,
        _suggested: u16,
        lifetime: Duration,
    ) -> impl Future<Output = Result<Allocation, NatPmpError>> + Send {
        self.requesters.lock().push(requester);
        let alloc = Allocation {
            external_port: 60_001,
            internal_ip: *requester.ip(),
            internal_port,
            proto,
            expires_at: Instant::now() + lifetime,
        };
        async move { Ok(alloc) }
    }

    async fn release(&self, _alloc: &Allocation) -> Result<(), NatPmpError> {
        Ok(())
    }

    async fn release_by_client(
        &self,
        _client_ip: Ipv4Addr,
        _internal_port: u16,
        _proto: Proto,
    ) -> Result<bool, NatPmpError> {
        Ok(false)
    }

    fn rate_limit_status(&self, _client_ip: Ipv4Addr) -> RateLimitInfo {
        RateLimitInfo {
            attempts_remaining: 5,
            window_reset_secs: 0,
        }
    }

    async fn restore(&self, _entries: Vec<Allocation>) -> Vec<Allocation> {
        Vec::new()
    }
}

fn udp_map_frame(internal_port: u16) -> Vec<u8> {
    let mut frame = vec![0x00, 0x01, 0x00, 0x00];
    frame.extend_from_slice(&internal_port.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x02, 0x58]);
    frame
}

async fn roundtrip(server: SocketAddr, client: &UdpSocket, frame: &[u8]) -> Vec<u8> {
    client.send_to(frame, server).await.expect("send_to");
    let mut buf = [0u8; 64];
    let (n, _) = tokio::time::timeout(TIMEOUT, client.recv_from(&mut buf))
        .await
        .expect("response before timeout")
        .expect("recv_from");
    buf[..n].to_vec()
}

#[tokio::test]
async fn the_backend_learns_the_socket_a_map_request_came_from() {
    let backend = Arc::new(Recording::default());
    let permissive: SourceFilter = Arc::new(|_| true);
    let server = Server::bind_with_filter(
        "127.0.0.1:0".parse().expect("addr"),
        Arc::clone(&backend),
        PUBLIC,
        permissive,
    )
    .await
    .expect("bind server");
    let server_addr = server.local_addr().expect("local_addr");
    tokio::spawn(server.run());

    let client = UdpSocket::bind("127.0.0.1:0").await.expect("bind client");
    let SocketAddr::V4(local) = client.local_addr().expect("client addr") else {
        panic!("bound on IPv4");
    };
    let resp = roundtrip(server_addr, &client, &udp_map_frame(local.port())).await;

    assert_eq!(u16::from_be_bytes([resp[2], resp[3]]), 0, "Success");
    assert_eq!(
        *backend.requesters.lock(),
        vec![local],
        "the requester's address AND source port reach the backend"
    );
}

#[tokio::test]
async fn a_backend_that_ignores_the_requester_is_served_through_allocate() {
    // Existing backends implement `allocate` only; the provided
    // `allocate_from` must keep serving them unchanged.
    let backend = Arc::new(StubBackend::new());
    let got = backend
        .allocate_from(
            SocketAddrV4::new(Ipv4Addr::new(10, 66, 0, 5), 40_001),
            Proto::Udp,
            40_001,
            0,
            Duration::from_secs(600),
        )
        .await
        .expect("granted");
    assert_eq!(got.internal_ip, Ipv4Addr::new(10, 66, 0, 5));
    assert_eq!(got.internal_port, 40_001);
    assert_eq!(backend.allocator().active_count(), 1);
}
