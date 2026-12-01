//! The datapath half: the state the device decorator and the in-tunnel
//! transport share, the decorator itself, and the observer's report queue.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

use parking_lot::Mutex;
use tokio::sync::{Notify, mpsc, watch};
use warrenguard_natpmp_client::{BoxFuture, GatewayFlow, GatewayTransport};
use warrenguard_transport_core::PacketDevice;

use crate::LocalPort;
use crate::packet::{build_udp4, parse_udp4};
use crate::seen::SeenPorts;

/// The NAT-PMP server port on the gateway (RFC 6886).
const NATPMP_PORT: u16 = 5351;
/// A tunnel session is up: requests may be injected and answers taken out.
const ACTIVE: u8 = 1;
/// New source ports are reported to the mapper.
const OBSERVE: u8 = 2;
/// Injected requests wait for the uplink.
const PENDING: u8 = 4;
/// At least one exchange waits for its answer on the downlink.
const IN_FLIGHT: u8 = 8;

/// Exchanges that may wait for an answer at once. A lease has at most one,
/// plus a release racing the next request.
const MAX_IN_FLIGHT: usize = 64;
/// Injected requests waiting for the uplink pump at most.
const MAX_QUEUED: usize = 64;
/// Answers queued per exchange; the client reads the first.
const ANSWERS_PER_EXCHANGE: usize = 2;

/// The addresses of one tunnel session.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TunnelSession {
    /// This client's address inside the tunnel, the source of every request.
    pub tunnel_ip: Ipv4Addr,
    /// The tunnel gateway answering NAT-PMP on port 5351.
    pub gateway: Ipv4Addr,
}

// The tunnel address is a per-session correlation handle: never rendered.
impl std::fmt::Debug for TunnelSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TunnelSession(..)")
    }
}

/// What the mapper follows of the tunnel: whether it is up, and a counter that
/// moves on every new exit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionState {
    pub up: bool,
    pub epoch: u64,
}

/// A snapshot of the datapath counters. Counts only: no address, no port.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct PathCounters {
    /// New source ports reported to the mapper.
    pub observed: u64,
    /// Reports dropped because the queue was full.
    pub observations_dropped: u64,
    /// Requests written into the uplink.
    pub injected: u64,
    /// Requests refused because the injection queue was full.
    pub injection_refused: u64,
    /// Gateway answers taken out of the downlink.
    pub answers_taken: u64,
}

#[derive(Default)]
struct Counters {
    observed: AtomicU64,
    observations_dropped: AtomicU64,
    injected: AtomicU64,
    injection_refused: AtomicU64,
    answers_taken: AtomicU64,
}

struct InFlight {
    id: u64,
    answers: mpsc::Sender<Vec<u8>>,
}

pub(crate) struct Shared {
    flags: AtomicU8,
    tunnel_ip: AtomicU32,
    gateway: AtomicU32,
    seen: SeenPorts,
    reports: mpsc::Sender<LocalPort>,
    in_flight: Mutex<HashMap<u16, InFlight>>,
    next_exchange: AtomicU64,
    queued: Mutex<VecDeque<Vec<u8>>>,
    wake: Notify,
    session: watch::Sender<SessionState>,
    counters: Counters,
}

impl Shared {
    fn flags(&self) -> u8 {
        self.flags.load(Ordering::Acquire)
    }

    fn session_addrs(&self) -> (Ipv4Addr, Ipv4Addr) {
        (
            Ipv4Addr::from(self.tunnel_ip.load(Ordering::Acquire)),
            Ipv4Addr::from(self.gateway.load(Ordering::Acquire)),
        )
    }

    /// The uplink hook: reports the first UDP packet of a new source port of
    /// this session's address, never waiting.
    fn observe_uplink(&self, packet: &[u8]) {
        if self.flags() & (ACTIVE | OBSERVE) != ACTIVE | OBSERVE {
            return;
        }
        let Some(udp) = parse_udp4(packet) else {
            return;
        };
        if u32::from(udp.src) != self.tunnel_ip.load(Ordering::Relaxed)
            || udp.src_port == 0
            || never_mapped(udp.dst, udp.dst_port)
        {
            return;
        }
        let Some(port) = LocalPort::new(udp.src_port) else {
            return;
        };
        if !self.seen.first_sight(udp.src_port) {
            return;
        }
        if self.reports.try_send(port).is_ok() {
            self.counters.observed.fetch_add(1, Ordering::Relaxed);
        } else {
            // Not lost for good: the port's next packet reports again.
            self.seen.forget(udp.src_port);
            self.counters
                .observations_dropped
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The downlink hook: takes out a gateway answer for an exchange in
    /// flight on that exact port. `false` leaves the packet to the host.
    fn take_answer(&self, packet: &[u8]) -> bool {
        if self.flags() & (ACTIVE | IN_FLIGHT) != ACTIVE | IN_FLIGHT {
            return false;
        }
        let Some(udp) = parse_udp4(packet) else {
            return false;
        };
        let (tunnel_ip, gateway) = self.session_addrs();
        if udp.src_port != NATPMP_PORT
            || udp.src != gateway
            || udp.dst != tunnel_ip
            || udp.more_fragments
        {
            return false;
        }
        let in_flight = self.in_flight.lock();
        let Some(exchange) = in_flight.get(&udp.dst_port) else {
            return false;
        };
        // A full queue means the client already has an answer to read.
        let _ = exchange.answers.try_send(packet[udp.payload()].to_vec());
        self.counters.answers_taken.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// The next injected request, if any.
    fn take_queued(&self) -> Option<Vec<u8>> {
        if self.flags() & PENDING == 0 {
            return None;
        }
        let mut queued = self.queued.lock();
        let packet = queued.pop_front();
        if queued.is_empty() {
            self.flags.fetch_and(!PENDING, Ordering::AcqRel);
        }
        packet
    }

    fn inject(&self, packet: Vec<u8>) -> io::Result<()> {
        {
            let mut queued = self.queued.lock();
            if queued.len() >= MAX_QUEUED {
                self.counters
                    .injection_refused
                    .fetch_add(1, Ordering::Relaxed);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            queued.push_back(packet);
            self.flags.fetch_or(PENDING, Ordering::AcqRel);
        }
        self.counters.injected.fetch_add(1, Ordering::Relaxed);
        // A stored permit: a reader that checks the queue before it waits
        // cannot miss this wake-up.
        self.wake.notify_one();
        Ok(())
    }

    fn end_exchange(&self, port: u16, id: u64) {
        let mut in_flight = self.in_flight.lock();
        if in_flight.get(&port).is_some_and(|e| e.id == id) {
            in_flight.remove(&port);
        }
        if in_flight.is_empty() {
            self.flags.fetch_and(!IN_FLIGHT, Ordering::AcqRel);
        }
    }

    pub(crate) fn forget_port(&self, port: LocalPort) {
        self.seen.forget(port.get());
    }

    pub(crate) fn is_up(&self) -> bool {
        self.flags() & ACTIVE != 0
    }

    pub(crate) fn session(&self) -> watch::Receiver<SessionState> {
        self.session.subscribe()
    }
}

/// Destinations no socket is mapped for: the tunnel's own network (the
/// gateway, its resolvers), DNS anywhere, and multicast or broadcast.
fn never_mapped(dst: Ipv4Addr, dst_port: u16) -> bool {
    let pool_mask = u32::MAX
        .checked_shl(32 - u32::from(warrenguard_config::TUNNEL_POOL_PREFIX))
        .unwrap_or(0);
    let in_pool = u32::from(dst) & pool_mask
        == u32::from(warrenguard_config::TUNNEL_POOL_NETWORK) & pool_mask;
    in_pool || dst_port == 53 || dst.is_multicast() || dst.is_broadcast()
}

/// The handle the deployer drives the datapath half with: it wraps the
/// tunnel device, follows the session, and hands out the in-tunnel
/// transport. Cheap to clone; every clone is the same path.
#[derive(Clone)]
pub struct ConsentPath {
    shared: Arc<Shared>,
}

/// The reports of new source ports, read by the mapper.
pub struct Observations {
    pub(crate) rx: mpsc::Receiver<LocalPort>,
}

impl Observations {
    /// The next reported port, or `None` once the path is gone.
    pub async fn next(&mut self) -> Option<LocalPort> {
        self.rx.recv().await
    }

    /// A report already queued, without waiting.
    pub fn try_next(&mut self) -> Option<LocalPort> {
        self.rx.try_recv().ok()
    }
}

impl ConsentPath {
    /// Reports of new source ports queued at most; past it a report is
    /// dropped (and comes back on the port's next packet).
    pub const OBSERVATION_CAPACITY: usize = 64;

    /// A path with no session (everything passes) and observation off.
    #[must_use]
    pub fn new() -> (Self, Observations) {
        let (reports, rx) = mpsc::channel(Self::OBSERVATION_CAPACITY);
        let (session, _) = watch::channel(SessionState {
            up: false,
            epoch: 0,
        });
        let shared = Arc::new(Shared {
            flags: AtomicU8::new(0),
            tunnel_ip: AtomicU32::new(0),
            gateway: AtomicU32::new(0),
            seen: SeenPorts::new(),
            reports,
            in_flight: Mutex::new(HashMap::new()),
            next_exchange: AtomicU64::new(0),
            queued: Mutex::new(VecDeque::new()),
            wake: Notify::new(),
            session,
            counters: Counters::default(),
        });
        (Self { shared }, Observations { rx })
    }

    pub(crate) fn shared(&self) -> &Arc<Shared> {
        &self.shared
    }

    /// Wraps the tunnel device the pumps read and write.
    ///
    /// The wrapper races `device.recv()` against injected requests, so that
    /// read must be cancel safe (a TUN read is: a packet is taken off only
    /// once it is ready).
    pub fn wrap<D: PacketDevice>(&self, device: D) -> ConsentDevice<D> {
        ConsentDevice {
            inner: device,
            shared: Arc::clone(&self.shared),
        }
    }

    /// The transport whose requests leave from the mapped port inside this
    /// tunnel. A refresh loop over it sends a consenting Map request.
    #[must_use]
    pub fn transport(&self) -> Arc<dyn GatewayTransport> {
        Arc::new(InTunnelTransport {
            shared: Arc::clone(&self.shared),
        })
    }

    /// A tunnel session is up with these addresses. Called again while up,
    /// it means a new exit: every lease is mapped afresh.
    pub fn session_up(&self, session: TunnelSession) {
        self.shared
            .tunnel_ip
            .store(u32::from(session.tunnel_ip), Ordering::Release);
        self.shared
            .gateway
            .store(u32::from(session.gateway), Ordering::Release);
        self.shared.flags.fetch_or(ACTIVE, Ordering::AcqRel);
        self.shared.session.send_modify(|s| {
            s.up = true;
            s.epoch += 1;
        });
    }

    /// The tunnel now egresses through another exit, its addresses unchanged.
    pub fn exit_changed(&self) {
        self.shared.session.send_modify(|s| {
            if s.up {
                s.epoch += 1;
            }
        });
    }

    /// The tunnel is down: every exchange fails, nothing is injected or taken
    /// out, nothing is observed, and every lease is dropped.
    pub fn session_down(&self) {
        self.shared
            .flags
            .fetch_and(!(ACTIVE | PENDING | IN_FLIGHT), Ordering::AcqRel);
        self.shared.queued.lock().clear();
        self.shared.in_flight.lock().clear();
        self.shared.seen.clear();
        self.shared.session.send_modify(|s| s.up = false);
    }

    /// Turns the report of new source ports on or off.
    pub fn set_observing(&self, on: bool) {
        if on {
            self.shared.flags.fetch_or(OBSERVE, Ordering::AcqRel);
        } else {
            self.shared.flags.fetch_and(!OBSERVE, Ordering::AcqRel);
        }
    }

    /// The datapath counters.
    #[must_use]
    pub fn counters(&self) -> PathCounters {
        let c = &self.shared.counters;
        PathCounters {
            observed: c.observed.load(Ordering::Relaxed),
            observations_dropped: c.observations_dropped.load(Ordering::Relaxed),
            injected: c.injected.load(Ordering::Relaxed),
            injection_refused: c.injection_refused.load(Ordering::Relaxed),
            answers_taken: c.answers_taken.load(Ordering::Relaxed),
        }
    }

    /// The uplink hook alone, for the per-packet benchmark.
    #[cfg(feature = "bench-internals")]
    pub fn bench_uplink(&self, packet: &[u8]) {
        self.shared.observe_uplink(packet);
    }

    /// The downlink hook alone, for the per-packet benchmark.
    #[cfg(feature = "bench-internals")]
    #[must_use]
    pub fn bench_downlink(&self, packet: &[u8]) -> bool {
        self.shared.take_answer(packet)
    }
}

/// Writes requests into the tunnel from the mapped port, and reads their
/// answers back out of it.
struct InTunnelTransport {
    shared: Arc<Shared>,
}

struct InTunnelFlow {
    shared: Arc<Shared>,
    port: u16,
    id: u64,
    answers: mpsc::Receiver<Vec<u8>>,
}

impl GatewayTransport for InTunnelTransport {
    fn open(&self, internal_port: u16) -> BoxFuture<'_, io::Result<Box<dyn GatewayFlow>>> {
        let opened = self.open_now(internal_port);
        Box::pin(async move { opened })
    }
}

impl InTunnelTransport {
    fn open_now(&self, port: u16) -> io::Result<Box<dyn GatewayFlow>> {
        if port == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.shared.flags() & ACTIVE == 0 {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let mut in_flight = self.shared.in_flight.lock();
        if in_flight.contains_key(&port) {
            return Err(io::ErrorKind::AddrInUse.into());
        }
        if in_flight.len() >= MAX_IN_FLIGHT {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let id = self.shared.next_exchange.fetch_add(1, Ordering::Relaxed);
        let (tx, answers) = mpsc::channel(ANSWERS_PER_EXCHANGE);
        in_flight.insert(port, InFlight { id, answers: tx });
        self.shared.flags.fetch_or(IN_FLIGHT, Ordering::AcqRel);
        Ok(Box::new(InTunnelFlow {
            shared: Arc::clone(&self.shared),
            port,
            id,
            answers,
        }))
    }
}

impl GatewayFlow for InTunnelFlow {
    fn send<'a>(&'a mut self, datagram: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        let sent = if self.shared.flags() & ACTIVE == 0 {
            Err(io::ErrorKind::NotConnected.into())
        } else {
            let (tunnel_ip, gateway) = self.shared.session_addrs();
            self.shared.inject(build_udp4(
                SocketAddrV4::new(tunnel_ip, self.port),
                SocketAddrV4::new(gateway, NATPMP_PORT),
                datagram,
            ))
        };
        Box::pin(async move { sent })
    }

    fn recv<'a>(&'a mut self, buf: &'a mut [u8]) -> BoxFuture<'a, io::Result<usize>> {
        Box::pin(async move {
            let answer = self.answers.recv().await.ok_or(io::ErrorKind::BrokenPipe)?;
            let n = answer.len().min(buf.len());
            buf[..n].copy_from_slice(&answer[..n]);
            Ok(n)
        })
    }
}

impl Drop for InTunnelFlow {
    fn drop(&mut self) {
        self.shared.end_exchange(self.port, self.id);
    }
}

/// The tunnel device with the consent path on it: injected requests join the
/// uplink, their answers leave the downlink, and every other packet passes
/// byte-identical. With no session and observation off, each packet costs
/// one atomic load.
pub struct ConsentDevice<D> {
    inner: D,
    shared: Arc<Shared>,
}

impl<D: Clone> Clone for ConsentDevice<D> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<D: PacketDevice> ConsentDevice<D> {
    /// One uplink read: an injected request first, else the device's next
    /// packet, raced against a request injected meanwhile.
    async fn read_one(&self) -> io::Result<Vec<u8>> {
        loop {
            if self.shared.flags() & ACTIVE == 0 {
                return self.inner.recv().await;
            }
            if let Some(request) = self.shared.take_queued() {
                return Ok(request);
            }
            tokio::select! {
                biased;
                () = self.shared.wake.notified() => {}
                packet = self.inner.recv() => {
                    let packet = packet?;
                    self.shared.observe_uplink(&packet);
                    return Ok(packet);
                }
            }
        }
    }
}

impl<D: PacketDevice> PacketDevice for ConsentDevice<D> {
    async fn recv(&self) -> io::Result<Vec<u8>> {
        self.read_one().await
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        if self.shared.take_answer(packet) {
            return Ok(());
        }
        self.inner.send(packet).await
    }

    fn try_recv(&self) -> io::Result<Option<Vec<u8>>> {
        if self.shared.flags() & ACTIVE == 0 {
            return self.inner.try_recv();
        }
        if let Some(request) = self.shared.take_queued() {
            return Ok(Some(request));
        }
        let packet = self.inner.try_recv()?;
        if let Some(packet) = &packet {
            self.shared.observe_uplink(packet);
        }
        Ok(packet)
    }

    async fn recv_batch(&self, max: usize, out: &mut Vec<Vec<u8>>) -> io::Result<usize> {
        if self.shared.flags() & ACTIVE == 0 {
            return self.inner.recv_batch(max, out).await;
        }
        loop {
            if let Some(request) = self.shared.take_queued() {
                out.push(request);
                return Ok(1);
            }
            let start = out.len();
            tokio::select! {
                biased;
                () = self.shared.wake.notified() => {}
                read = self.inner.recv_batch(max, out) => {
                    let n = read?;
                    for packet in &out[start..] {
                        self.shared.observe_uplink(packet);
                    }
                    return Ok(n);
                }
            }
        }
    }

    async fn recv_batch_into(&self, bufs: &mut [Vec<u8>]) -> io::Result<usize> {
        if self.shared.flags() & ACTIVE == 0 {
            return self.inner.recv_batch_into(bufs).await;
        }
        let Some(first) = bufs.first_mut() else {
            return Ok(0);
        };
        if let Some(request) = self.shared.take_queued() {
            first.clear();
            first.extend_from_slice(&request);
            return Ok(1);
        }
        loop {
            tokio::select! {
                biased;
                () = self.shared.wake.notified() => {
                    if let Some(request) = self.shared.take_queued()
                        && let Some(first) = bufs.first_mut()
                    {
                        first.clear();
                        first.extend_from_slice(&request);
                        return Ok(1);
                    }
                }
                read = self.inner.recv_batch_into(bufs) => {
                    let n = read?;
                    for packet in bufs.iter().take(n) {
                        self.shared.observe_uplink(packet);
                    }
                    return Ok(n);
                }
            }
        }
    }

    async fn send_batch(&self, packets: &mut Vec<Vec<u8>>) -> io::Result<usize> {
        let count = packets.len();
        if self.shared.flags() & IN_FLIGHT != 0 {
            packets.retain(|p| !self.shared.take_answer(p));
        }
        self.inner.send_batch(packets).await?;
        // Answers taken out count as delivered: the pump wrote them where
        // they belong.
        Ok(count)
    }

    async fn send_batch_bytes(&self, packets: &mut Vec<bytes::Bytes>) -> io::Result<usize> {
        let count = packets.len();
        if self.shared.flags() & IN_FLIGHT != 0 {
            packets.retain(|p| !self.shared.take_answer(p));
        }
        self.inner.send_batch_bytes(packets).await?;
        Ok(count)
    }
}
