//! Where a NAT-PMP exchange leaves from.
//!
//! The default path is a kernel UDP socket connected to the gateway
//! ([`KernelSocketTransport`]): its source port is whatever the kernel
//! picks. A deployer that needs the request to leave from the mapped port
//! itself (a server that reads the request's source port as the
//! requester's proof that it holds the mapped socket) supplies its own
//! [`GatewayTransport`], typically one that writes the request into its
//! tunnel as a crafted packet. The request bytes, the retransmissions and
//! the refresh cadence are the same on both paths.

use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;

use tokio::net::UdpSocket;

/// A boxed `Send` future, so the transport traits stay object safe.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Opens the channel one request, with its retransmissions, travels on.
pub trait GatewayTransport: Send + Sync + 'static {
    /// Opens a flow for a request mapping `internal_port`. Every attempt of
    /// that request, and only that request, goes through the returned flow.
    ///
    /// # Errors
    ///
    /// The flow cannot be opened (no socket, no tunnel, too many exchanges
    /// in flight). The caller treats it as a transient failure.
    fn open(&self, internal_port: u16) -> BoxFuture<'_, io::Result<Box<dyn GatewayFlow>>>;

    /// Moves whenever the requests may start reaching another gateway (the
    /// tunnel changed exits). The two legs of a TCP+UDP pair are one cycle:
    /// one that sees this move between its legs starts over, or its second
    /// leg would suggest a port the first got from the previous gateway. The
    /// kernel path never moves.
    fn epoch(&self) -> u64 {
        0
    }
}

/// One request's channel to the gateway.
pub trait GatewayFlow: Send {
    /// Sends one complete NAT-PMP datagram (trailer included).
    ///
    /// # Errors
    ///
    /// The datagram could not be handed to the network.
    fn send<'a>(&'a mut self, datagram: &'a [u8]) -> BoxFuture<'a, io::Result<()>>;

    /// Waits for the gateway's next datagram on this flow and copies it into
    /// `buf`, returning its length. Must be cancel safe: the caller races it
    /// against its retransmission timer.
    ///
    /// # Errors
    ///
    /// The flow is closed.
    fn recv<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>>;
}

/// The kernel socket path: a fresh UDP socket per request, connected to the
/// gateway, optionally bound to a local address to force the egress
/// interface.
#[derive(Debug, Clone, Copy)]
pub struct KernelSocketTransport {
    server: SocketAddr,
    bind_addr: Option<IpAddr>,
}

impl KernelSocketTransport {
    /// Requests to `server`, from a socket bound to `bind_addr` when given
    /// (the unspecified address of `server`'s family otherwise).
    #[must_use]
    pub fn new(server: SocketAddr, bind_addr: Option<IpAddr>) -> Self {
        Self { server, bind_addr }
    }
}

struct KernelFlow(UdpSocket);

impl GatewayTransport for KernelSocketTransport {
    fn open(&self, internal_port: u16) -> BoxFuture<'_, io::Result<Box<dyn GatewayFlow>>> {
        Box::pin(async move {
            let local = match self.bind_addr {
                Some(ip) => SocketAddr::from((ip, 0)),
                None => match self.server {
                    SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
                    SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
                },
            };
            let sock = bind_away_from(internal_port, || UdpSocket::bind(local)).await?;
            sock.connect(self.server).await?;
            let flow: Box<dyn GatewayFlow> = Box::new(KernelFlow(sock));
            Ok(flow)
        })
    }
}

/// How many ephemeral sockets the kernel path draws before it gives up on
/// one whose port differs from the mapped port.
const DISTINCT_PORT_ATTEMPTS: usize = 4;

/// A socket from `bind` whose port is not `internal_port`.
///
/// A server that reads a request leaving from the mapped port as the
/// requester's proof that it holds the mapped socket would take a request
/// that happened to get that port from the kernel as consent, for a rule
/// that never asked for it. A socket that drew the mapped port is held while
/// the next one is drawn, so the kernel cannot hand it out again; past
/// [`DISTINCT_PORT_ATTEMPTS`] the exchange fails rather than send from it.
async fn bind_away_from<F, Fut>(internal_port: u16, mut bind: F) -> io::Result<UdpSocket>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = io::Result<UdpSocket>>,
{
    let mut drawn = Vec::new();
    for _ in 0..DISTINCT_PORT_ATTEMPTS {
        let sock = bind().await?;
        if internal_port == 0 || sock.local_addr()?.port() != internal_port {
            return Ok(sock);
        }
        drawn.push(sock);
    }
    Err(io::Error::new(
        io::ErrorKind::AddrInUse,
        "every socket drawn for the exchange had the mapped port",
    ))
}

impl GatewayFlow for KernelFlow {
    fn send<'a>(&'a mut self, datagram: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        Box::pin(async move { self.0.send(datagram).await.map(|_| ()) })
    }

    fn recv<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(self.0.recv(buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn std_socket() -> std::net::UdpSocket {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
        sock.set_nonblocking(true).expect("nonblocking");
        sock
    }

    // The kernel handed out the rule's own port: the exchange draws another
    // socket instead of sending a request the server would read as consent.
    #[tokio::test]
    async fn a_socket_that_drew_the_mapped_port_is_never_used() {
        let collided = std_socket();
        let mapped = collided.local_addr().expect("addr").port();
        let mut first = Some(collided);
        let sock = bind_away_from(mapped, || {
            let next = first.take().unwrap_or_else(std_socket);
            async move { UdpSocket::from_std(next) }
        })
        .await
        .expect("another port");
        assert_ne!(sock.local_addr().expect("addr").port(), mapped);
    }

    #[tokio::test]
    async fn an_exchange_fails_when_every_draw_has_the_mapped_port() {
        let collided = std_socket();
        let mapped = collided.local_addr().expect("addr").port();
        let outcome = bind_away_from(mapped, || {
            let same = collided.try_clone().expect("clone");
            async move { UdpSocket::from_std(same) }
        })
        .await;
        assert_eq!(
            outcome.map(|_| ()).map_err(|e| e.kind()),
            Err(io::ErrorKind::AddrInUse)
        );
    }
}
