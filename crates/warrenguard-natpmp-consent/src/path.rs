//! The datapath half: the state the device decorator and the in-tunnel
//! transport share, the decorator itself, and the observer's report queue.

use std::collections::{HashMap, VecDeque};
use std::future::{Future, poll_fn};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::task::Poll;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{Notify, mpsc, watch};
use tokio::time::Instant;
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
/// At least one port has just ended an exchange.
const TOMBSTONED: u8 = 16;

/// Exchanges that may wait for an answer at once.
const MAX_IN_FLIGHT: usize = 64;
/// Injected requests waiting for the uplink pump at most.
const MAX_QUEUED: usize = 64;
/// Answers queued per exchange; the client reads the first.
const ANSWERS_PER_EXCHANGE: usize = 2;
/// Ports that just ended an exchange, remembered at most.
const MAX_TOMBSTONES: usize = 64;
/// How long a duplicate answer to an ended exchange is still taken out, so it
/// never reaches the application's socket on that port.
const TOMBSTONE_FOR: Duration = Duration::from_secs(2);
/// How long an exchange waits for the previous one on its port to end.
const OPEN_WAIT: Duration = Duration::from_millis(400);
// A release opens its exchange and makes one attempt within the client's
// release budget: the wait for the port must leave room for that attempt.
const _: () = assert!(
    OPEN_WAIT.as_millis() + (warrenguard_natpmp_client::INITIAL_TIMEOUT_MS as u128)
        < warrenguard_natpmp_client::RELEASE_BUDGET.as_millis()
);
/// The largest datagram an exchange may send: what fits a 1280-byte packet.
pub(crate) const MAX_REQUEST_LEN: usize = 1280 - 28;

/// The addresses of one tunnel session. Built with [`TunnelSession::new`].
#[derive(Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct TunnelSession {
    /// This client's address inside the tunnel, the source of every request.
    pub tunnel_ip: Ipv4Addr,
    /// The tunnel gateway answering NAT-PMP on port 5351.
    pub gateway: Ipv4Addr,
    /// Prefix length of the tunnel's own network around `tunnel_ip`: no
    /// socket talking to an address inside it is ever mapped.
    pub pool_prefix: u8,
}

impl TunnelSession {
    /// A session at `tunnel_ip` behind `gateway`, in a tunnel network of
    /// `pool_prefix` bits (capped at 32).
    #[must_use]
    pub const fn new(tunnel_ip: Ipv4Addr, gateway: Ipv4Addr, pool_prefix: u8) -> Self {
        Self {
            tunnel_ip,
            gateway,
            pool_prefix: if pool_prefix > 32 { 32 } else { pool_prefix },
        }
    }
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
    pub(crate) up: bool,
    pub(crate) epoch: u64,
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
    /// Requests refused: queue full, or their session or exit has ended.
    pub injection_refused: u64,
    /// Gateway answers taken out of the downlink, duplicates included.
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

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

struct InFlight {
    id: u64,
    answers: mpsc::Sender<Vec<u8>>,
}

/// Everything an exchange touches, under one lock: a request is queued, and
/// an exchange opened, only for the generation it belongs to.
#[derive(Default)]
struct Exchanges {
    /// Moves on every session start, exit change and session end. An
    /// exchange opened under an older generation can no longer send.
    generation: u64,
    queued: VecDeque<Vec<u8>>,
    in_flight: HashMap<u16, InFlight>,
    tombstones: VecDeque<(u16, Instant)>,
    next_id: u64,
}

pub(crate) struct Shared {
    flags: AtomicU8,
    /// Milliseconds since `epoch` at which the latest tombstone expires, so
    /// the downlink can drop its guard without parsing a packet.
    tombstoned_until: AtomicU64,
    epoch: Instant,
    /// Tunnel address in the high half, gateway in the low half: one load
    /// reads a consistent pair.
    addrs: AtomicU64,
    pool_prefix: AtomicU8,
    seen: SeenPorts,
    reports: mpsc::Sender<LocalPort>,
    exchanges: Mutex<Exchanges>,
    /// Woken when a request is queued.
    wake: Notify,
    /// Woken when an exchange ends, for the next one on its port.
    ended: Notify,
    session: watch::Sender<SessionState>,
    counters: Counters,
}

impl Shared {
    fn flags(&self) -> u8 {
        self.flags.load(Ordering::Acquire)
    }

    fn session_addrs(&self) -> (Ipv4Addr, Ipv4Addr) {
        let both = self.addrs.load(Ordering::Acquire);
        let high = u32::try_from(both >> 32).unwrap_or(0);
        let low = u32::try_from(both & u64::from(u32::MAX)).unwrap_or(0);
        (Ipv4Addr::from(high), Ipv4Addr::from(low))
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
        let (tunnel_ip, _) = self.session_addrs();
        if udp.src != tunnel_ip || self.never_mapped(tunnel_ip, udp.dst, udp.dst_port) {
            return;
        }
        let Some(port) = LocalPort::new(udp.src_port) else {
            return;
        };
        if !self.seen.first_sight(udp.src_port) {
            return;
        }
        if self.reports.try_send(port).is_ok() {
            bump(&self.counters.observed);
        } else {
            // Not lost for good: the port's next packet reports again.
            self.seen.forget(udp.src_port);
            bump(&self.counters.observations_dropped);
        }
    }

    /// Destinations no socket is mapped for: the tunnel's own network (the
    /// gateway, its resolvers), DNS anywhere, and multicast or broadcast.
    fn never_mapped(&self, tunnel_ip: Ipv4Addr, dst: Ipv4Addr, dst_port: u16) -> bool {
        let prefix = u32::from(self.pool_prefix.load(Ordering::Relaxed).min(32));
        let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
        let in_pool = u32::from(dst) & mask == u32::from(tunnel_ip) & mask;
        in_pool || dst_port == 53 || dst.is_multicast() || dst.is_broadcast()
    }

    /// The downlink hook: takes out a gateway answer for an exchange in
    /// flight on that exact port, or for one that has just ended. `false`
    /// leaves the packet to the host.
    fn take_answer(&self, packet: &[u8]) -> bool {
        let flags = self.flags();
        if flags & (IN_FLIGHT | TOMBSTONED) == 0 {
            return false;
        }
        if flags & IN_FLIGHT == 0 && self.tombstones_expired() {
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
        let mut exchanges = self.exchanges.lock();
        if let Some(exchange) = exchanges.in_flight.get(&udp.dst_port) {
            // A full queue means the client already has an answer to read.
            let _ = exchange.answers.try_send(packet[udp.payload()].to_vec());
            bump(&self.counters.answers_taken);
            return true;
        }
        if exchanges.tombstones.is_empty() {
            self.flags.fetch_and(!TOMBSTONED, Ordering::AcqRel);
            return false;
        }
        let now = Instant::now();
        while exchanges
            .tombstones
            .front()
            .is_some_and(|(_, until)| *until <= now)
        {
            exchanges.tombstones.pop_front();
        }
        if exchanges.tombstones.is_empty() {
            self.flags.fetch_and(!TOMBSTONED, Ordering::AcqRel);
            return false;
        }
        let duplicate = exchanges
            .tombstones
            .iter()
            .any(|(port, _)| *port == udp.dst_port);
        if duplicate {
            bump(&self.counters.answers_taken);
        }
        duplicate
    }

    fn millis_since_epoch(&self) -> u64 {
        u64::try_from(Instant::now().duration_since(self.epoch).as_millis()).unwrap_or(u64::MAX)
    }

    /// With no exchange in flight: whether every tombstone has expired, in
    /// which case the downlink guard is dropped. Read before any parsing.
    fn tombstones_expired(&self) -> bool {
        if self.millis_since_epoch() < self.tombstoned_until.load(Ordering::Acquire) {
            return false;
        }
        let mut exchanges = self.exchanges.lock();
        // Re-read under the lock: an exchange that ended meanwhile moved it.
        if self.millis_since_epoch() >= self.tombstoned_until.load(Ordering::Acquire) {
            exchanges.tombstones.clear();
            self.flags.fetch_and(!TOMBSTONED, Ordering::AcqRel);
        }
        true
    }

    /// The next injected request, if any.
    fn take_queued(&self) -> Option<Vec<u8>> {
        let mut exchanges = self.exchanges.lock();
        let packet = exchanges.queued.pop_front();
        if exchanges.queued.is_empty() {
            self.flags.fetch_and(!PENDING, Ordering::AcqRel);
        }
        packet
    }

    /// Queues `packet` for the uplink, for an exchange of `generation`.
    fn inject(&self, generation: u64, packet: Vec<u8>) -> io::Result<()> {
        {
            let mut exchanges = self.exchanges.lock();
            if self.flags() & ACTIVE == 0 || exchanges.generation != generation {
                bump(&self.counters.injection_refused);
                return Err(io::ErrorKind::NotConnected.into());
            }
            if exchanges.queued.len() >= MAX_QUEUED {
                bump(&self.counters.injection_refused);
                return Err(io::ErrorKind::WouldBlock.into());
            }
            exchanges.queued.push_back(packet);
            self.flags.fetch_or(PENDING, Ordering::AcqRel);
        }
        bump(&self.counters.injected);
        // A stored permit: a reader that checks the queue before it waits
        // cannot miss this wake-up.
        self.wake.notify_one();
        Ok(())
    }

    fn end_exchange(&self, port: u16, id: u64, generation: u64) {
        {
            let mut exchanges = self.exchanges.lock();
            if exchanges.in_flight.get(&port).is_some_and(|e| e.id == id) {
                exchanges.in_flight.remove(&port);
                if exchanges.generation == generation {
                    if exchanges.tombstones.len() >= MAX_TOMBSTONES {
                        exchanges.tombstones.pop_front();
                    }
                    exchanges
                        .tombstones
                        .push_back((port, Instant::now() + TOMBSTONE_FOR));
                    let until = self.millis_since_epoch().saturating_add(
                        u64::try_from(TOMBSTONE_FOR.as_millis()).unwrap_or(u64::MAX),
                    );
                    self.tombstoned_until.fetch_max(until, Ordering::AcqRel);
                    self.flags.fetch_or(TOMBSTONED, Ordering::AcqRel);
                }
            }
            if exchanges.in_flight.is_empty() {
                self.flags.fetch_and(!IN_FLIGHT, Ordering::AcqRel);
            }
        }
        self.ended.notify_waiters();
    }

    /// A new generation: whatever was queued or in flight belonged to a
    /// session or an exit that is gone.
    fn new_generation(&self, active: bool, keep_tombstones: bool) {
        {
            let mut exchanges = self.exchanges.lock();
            exchanges.generation += 1;
            exchanges.queued.clear();
            exchanges.in_flight.clear();
            if !keep_tombstones {
                exchanges.tombstones.clear();
            }
            let mut cleared = PENDING | IN_FLIGHT;
            if !keep_tombstones {
                cleared |= TOMBSTONED;
            }
            if active {
                self.flags.fetch_or(ACTIVE, Ordering::AcqRel);
            } else {
                cleared |= ACTIVE;
            }
            self.flags.fetch_and(!cleared, Ordering::AcqRel);
        }
        self.ended.notify_waiters();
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

    /// Runs `inner` until it completes, or until a request is queued, in which
    /// case it is dropped and `None` returned. `inner` is polled first, so a
    /// ready read costs no wake-up registration; the inner read must be cancel
    /// safe.
    async fn race<F: Future>(&self, inner: F) -> Option<F::Output> {
        let mut inner = pin!(inner);
        let mut woken: Pin<&mut Option<tokio::sync::futures::Notified<'_>>> = pin!(None);
        poll_fn(|cx| {
            if let Poll::Ready(out) = inner.as_mut().poll(cx) {
                return Poll::Ready(Some(out));
            }
            if woken.is_none() {
                woken.set(Some(self.wake.notified()));
            }
            match woken
                .as_mut()
                .as_pin_mut()
                .map(|notified| notified.poll(cx))
            {
                Some(Poll::Ready(())) => Poll::Ready(None),
                _ => Poll::Pending,
            }
        })
        .await
    }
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
            tombstoned_until: AtomicU64::new(0),
            epoch: Instant::now(),
            addrs: AtomicU64::new(0),
            pool_prefix: AtomicU8::new(32),
            seen: SeenPorts::new(),
            reports,
            exchanges: Mutex::new(Exchanges::default()),
            wake: Notify::new(),
            ended: Notify::new(),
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
    /// The wrapper races the device's reads against injected requests, so
    /// those reads must be cancel safe (a TUN read is: a packet is taken off
    /// only once it is ready).
    pub fn wrap<D: PacketDevice>(&self, device: D) -> ConsentDevice<D> {
        ConsentDevice {
            inner: device,
            shared: Arc::clone(&self.shared),
        }
    }

    /// The transport whose requests leave from the mapped port inside this
    /// tunnel. A refresh loop over it sends a consenting Map request.
    ///
    /// No ownership check stands behind it: whatever binds the port gets a
    /// source-stable public port, linkable across every destination it talks
    /// to. Use it only for a port the user chose to make consenting, and
    /// never for a port another loop keeps mapped without consent (the exit
    /// obeys the latest request, and the two would flip the mapping).
    #[must_use]
    pub fn transport(&self) -> Arc<dyn GatewayTransport> {
        Arc::new(InTunnelTransport {
            shared: Arc::clone(&self.shared),
        })
    }

    /// A tunnel session is up with these addresses. Called again while up,
    /// it means a new exit: every lease is mapped afresh. Every exchange of
    /// the previous session or exit ends, and nothing it queued is sent.
    pub fn session_up(&self, session: TunnelSession) {
        let both =
            (u64::from(u32::from(session.tunnel_ip)) << 32) | u64::from(u32::from(session.gateway));
        self.shared.addrs.store(both, Ordering::Release);
        self.shared
            .pool_prefix
            .store(session.pool_prefix.min(32), Ordering::Release);
        self.shared.new_generation(true, false);
        self.shared.session.send_modify(|s| {
            s.up = true;
            s.epoch += 1;
        });
    }

    /// The tunnel now egresses through another exit, its addresses
    /// unchanged. Every exchange with the previous exit ends, and nothing it
    /// queued is sent.
    ///
    /// Call it before the datapath switches exits: a request queued for the
    /// old exit and still in the queue when the switch happens would reach
    /// the new one.
    pub fn exit_changed(&self) {
        let up = self.shared.is_up();
        self.shared.new_generation(up, true);
        self.shared.session.send_modify(|s| {
            if s.up {
                s.epoch += 1;
            }
        });
    }

    /// The tunnel is down: every exchange fails, nothing is injected or taken
    /// out, nothing is observed, and every lease is dropped.
    pub fn session_down(&self) {
        self.shared.new_generation(false, false);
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
    generation: u64,
    answers: mpsc::Receiver<Vec<u8>>,
}

impl GatewayTransport for InTunnelTransport {
    fn open(&self, internal_port: u16) -> BoxFuture<'_, io::Result<Box<dyn GatewayFlow>>> {
        Box::pin(self.open_flow(internal_port))
    }

    /// The exchanges' generation: it moves on a new session, an exit change
    /// and the session's end.
    fn epoch(&self) -> u64 {
        self.shared.exchanges.lock().generation
    }
}

impl InTunnelTransport {
    /// One exchange per port at a time: a new one waits, bounded, for the
    /// previous one to end, so a delete and the next map never cross.
    async fn open_flow(&self, port: u16) -> io::Result<Box<dyn GatewayFlow>> {
        if port == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let deadline = Instant::now() + OPEN_WAIT;
        loop {
            let ended = self.shared.ended.notified();
            let mut ended = pin!(ended);
            ended.as_mut().enable();
            {
                let mut exchanges = self.shared.exchanges.lock();
                if self.shared.flags() & ACTIVE == 0 {
                    return Err(io::ErrorKind::NotConnected.into());
                }
                if !exchanges.in_flight.contains_key(&port) {
                    if exchanges.in_flight.len() >= MAX_IN_FLIGHT {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    let id = exchanges.next_id;
                    exchanges.next_id += 1;
                    let generation = exchanges.generation;
                    let (tx, answers) = mpsc::channel(ANSWERS_PER_EXCHANGE);
                    exchanges
                        .in_flight
                        .insert(port, InFlight { id, answers: tx });
                    exchanges.tombstones.retain(|(p, _)| *p != port);
                    self.shared.flags.fetch_or(IN_FLIGHT, Ordering::AcqRel);
                    return Ok(Box::new(InTunnelFlow {
                        shared: Arc::clone(&self.shared),
                        port,
                        id,
                        generation,
                        answers,
                    }));
                }
            }
            if tokio::time::timeout_at(deadline, ended).await.is_err() {
                return Err(io::ErrorKind::AddrInUse.into());
            }
        }
    }
}

impl GatewayFlow for InTunnelFlow {
    fn send<'a>(&'a mut self, datagram: &'a [u8]) -> BoxFuture<'a, io::Result<()>> {
        let sent = if datagram.len() > MAX_REQUEST_LEN {
            Err(io::ErrorKind::InvalidInput.into())
        } else {
            let (tunnel_ip, gateway) = self.shared.session_addrs();
            self.shared.inject(
                self.generation,
                build_udp4(
                    SocketAddrV4::new(tunnel_ip, self.port),
                    SocketAddrV4::new(gateway, NATPMP_PORT),
                    datagram,
                ),
            )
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
        self.shared
            .end_exchange(self.port, self.id, self.generation);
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

impl<D: PacketDevice> PacketDevice for ConsentDevice<D> {
    async fn recv(&self) -> io::Result<Vec<u8>> {
        loop {
            let flags = self.shared.flags();
            if flags & PENDING != 0
                && let Some(request) = self.shared.take_queued()
            {
                return Ok(request);
            }
            if let Some(read) = self.shared.race(self.inner.recv()).await {
                let packet = read?;
                if flags & OBSERVE != 0 {
                    self.shared.observe_uplink(&packet);
                }
                return Ok(packet);
            }
        }
    }

    async fn send(&self, packet: &[u8]) -> io::Result<()> {
        if self.shared.take_answer(packet) {
            return Ok(());
        }
        self.inner.send(packet).await
    }

    fn try_recv(&self) -> io::Result<Option<Vec<u8>>> {
        let flags = self.shared.flags();
        if flags & PENDING != 0
            && let Some(request) = self.shared.take_queued()
        {
            return Ok(Some(request));
        }
        let packet = self.inner.try_recv()?;
        if flags & OBSERVE != 0
            && let Some(packet) = &packet
        {
            self.shared.observe_uplink(packet);
        }
        Ok(packet)
    }

    async fn recv_batch(&self, max: usize, out: &mut Vec<Vec<u8>>) -> io::Result<usize> {
        loop {
            let flags = self.shared.flags();
            if flags & PENDING != 0
                && let Some(request) = self.shared.take_queued()
            {
                out.push(request);
                return Ok(1);
            }
            let start = out.len();
            if let Some(read) = self.shared.race(self.inner.recv_batch(max, out)).await {
                let n = read?;
                if flags & OBSERVE != 0 {
                    for packet in &out[start..] {
                        self.shared.observe_uplink(packet);
                    }
                }
                return Ok(n);
            }
        }
    }

    async fn recv_batch_into(&self, bufs: &mut [Vec<u8>]) -> io::Result<usize> {
        loop {
            let flags = self.shared.flags();
            if flags & PENDING != 0
                && let Some(first) = bufs.first_mut()
                && let Some(request) = self.shared.take_queued()
            {
                first.clear();
                first.extend_from_slice(&request);
                return Ok(1);
            }
            if let Some(read) = self.shared.race(self.inner.recv_batch_into(bufs)).await {
                let n = read?;
                if flags & OBSERVE != 0 {
                    for packet in bufs.iter().take(n) {
                        self.shared.observe_uplink(packet);
                    }
                }
                return Ok(n);
            }
        }
    }

    async fn send_batch(&self, packets: &mut Vec<Vec<u8>>) -> io::Result<usize> {
        if self.shared.flags() & (IN_FLIGHT | TOMBSTONED) != 0 {
            packets.retain(|p| !self.shared.take_answer(p));
        }
        self.inner.send_batch(packets).await
    }

    async fn send_batch_bytes(&self, packets: &mut Vec<bytes::Bytes>) -> io::Result<usize> {
        if self.shared.flags() & (IN_FLIGHT | TOMBSTONED) != 0 {
            packets.retain(|p| !self.shared.take_answer(p));
        }
        self.inner.send_batch_bytes(packets).await
    }
}
