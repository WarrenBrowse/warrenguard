//! Shared test doubles: an IPv4/UDP codec written independently of the
//! crate's, a scripted exit that answers the injected NAT-PMP requests on the
//! far side of the device, and fake authoriser and slot provider.

#![allow(dead_code)]

use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::{mpsc, watch};
use warrenguard_natpmp_consent::{
    Authorizer, ConsentDevice, EntitlementSlot, LeaseState, LeaseTable, LocalPort, Refusal,
    RefusalReason, SlotProvider, Trigger, UnmapReason,
};
use warrenguard_natpmp_protocol::{
    MapProto, Request, Response, ResultCode, credential_trailer, parse_request, serialize_response,
};
use warrenguard_transport_core::{FakeTun, PacketDevice};

pub(crate) const TUNNEL_IP: Ipv4Addr = Ipv4Addr::new(10, 66, 3, 7);
pub(crate) const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
pub(crate) const PEER: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);

/// IPv4/UDP, header checksum only (the device never verifies one).
pub(crate) fn udp(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let total = 28 + payload.len();
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&u16::try_from(total).unwrap_or(u16::MAX).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.ip().octets());
    p[16..20].copy_from_slice(&dst.ip().octets());
    p[20..22].copy_from_slice(&src.port().to_be_bytes());
    p[22..24].copy_from_slice(&dst.port().to_be_bytes());
    p[24..26].copy_from_slice(
        &u16::try_from(8 + payload.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    p.extend_from_slice(payload);
    p
}

/// A TCP segment header, enough for the device to see "not UDP".
pub(crate) fn tcp(src: SocketAddrV4, dst: SocketAddrV4) -> Vec<u8> {
    let mut p = udp(src, dst, &[0u8; 12]);
    p[9] = 6;
    p
}

/// Source, destination and payload of an IPv4/UDP packet.
pub(crate) fn parse_udp(p: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, Vec<u8>)> {
    if p.len() < 28 || p[0] != 0x45 || p[9] != 17 {
        return None;
    }
    let ip = |at: usize| Ipv4Addr::new(p[at], p[at + 1], p[at + 2], p[at + 3]);
    let port = |at: usize| u16::from_be_bytes([p[at], p[at + 1]]);
    let udp_len = usize::from(port(24));
    Some((
        SocketAddrV4::new(ip(12), port(20)),
        SocketAddrV4::new(ip(16), port(22)),
        p[28..(20 + udp_len).min(p.len())].to_vec(),
    ))
}

pub(crate) fn from_tunnel(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(TUNNEL_IP, port)
}

pub(crate) fn gateway_natpmp() -> SocketAddrV4 {
    SocketAddrV4::new(GATEWAY, 5351)
}

/// One request the exit received through the tunnel.
#[derive(Debug, Clone)]
pub(crate) struct ExitRequest {
    pub(crate) source: SocketAddrV4,
    pub(crate) request: Request,
    pub(crate) credential: Option<Vec<u8>>,
}

/// How the scripted exit answers Map requests.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ExitPolicy {
    /// Grant `base + n` for the n-th grant, so a remap is visible.
    Grant {
        base: u16,
        lifetime_secs: u32,
    },
    Refuse(ResultCode),
    /// Record the request and never answer.
    Silent,
}

/// The far side of the tunnel: reads what the device hands the uplink,
/// answers NAT-PMP requests to the gateway and keeps everything else.
#[derive(Clone)]
pub(crate) struct ScriptedExit {
    pub(crate) requests: Arc<Mutex<Vec<ExitRequest>>>,
    pub(crate) host_uplink: Arc<Mutex<Vec<Vec<u8>>>>,
    pub(crate) policy: Arc<Mutex<ExitPolicy>>,
    grants: Arc<AtomicUsize>,
    /// Deletes received and left unanswered before the policy answers
    /// again, like deletes lost on the way back.
    pub(crate) lose_deletes: Arc<AtomicUsize>,
}

impl ScriptedExit {
    pub(crate) fn new(policy: ExitPolicy) -> Self {
        Self {
            requests: Arc::default(),
            host_uplink: Arc::default(),
            policy: Arc::new(Mutex::new(policy)),
            grants: Arc::default(),
            lose_deletes: Arc::default(),
        }
    }

    pub(crate) fn requests(&self) -> Vec<ExitRequest> {
        self.requests.lock().clone()
    }

    pub(crate) fn maps_for(&self, port: u16) -> Vec<ExitRequest> {
        self.requests()
            .into_iter()
            .filter(|r| matches!(r.request, Request::Map { internal_port, .. } if internal_port == port))
            .collect()
    }

    /// Plays the uplink pump: every packet the device yields goes here.
    pub(crate) fn spawn(&self, device: Arc<ConsentDevice<FakeTun>>) -> tokio::task::JoinHandle<()> {
        let exit = self.clone();
        tokio::spawn(async move {
            while let Ok(packet) = device.recv().await {
                let Some((source, dest, payload)) = parse_udp(&packet) else {
                    exit.host_uplink.lock().push(packet);
                    continue;
                };
                if dest != gateway_natpmp() {
                    exit.host_uplink.lock().push(packet);
                    continue;
                }
                let Ok(request) = parse_request(&payload) else {
                    continue;
                };
                exit.requests.lock().push(ExitRequest {
                    source,
                    request,
                    credential: credential_trailer(&payload).map(<[u8]>::to_vec),
                });
                if matches!(*exit.policy.lock(), ExitPolicy::Silent) {
                    continue;
                }
                if matches!(
                    request,
                    Request::Map {
                        lifetime_secs: 0,
                        ..
                    }
                ) && exit
                    .lose_deletes
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                    .is_ok()
                {
                    continue;
                }
                let response = match request {
                    Request::ExternalAddress => continue,
                    Request::Map {
                        proto,
                        internal_port,
                        lifetime_secs,
                        ..
                    } => exit.answer(proto, internal_port, lifetime_secs),
                };
                let reply = udp(gateway_natpmp(), source, &serialize_response(&response));
                if device.send(&reply).await.is_err() {
                    return;
                }
            }
        })
    }

    fn answer(&self, proto: MapProto, internal_port: u16, lifetime_secs: u32) -> Response {
        let (result_code, external_port, granted) = match (*self.policy.lock(), lifetime_secs) {
            (_, 0) => (ResultCode::Success, 0, 0),
            (
                ExitPolicy::Grant {
                    base,
                    lifetime_secs,
                },
                _,
            ) => {
                let n = self.grants.fetch_add(1, Ordering::SeqCst);
                (
                    ResultCode::Success,
                    base + u16::try_from(n).unwrap_or(0),
                    lifetime_secs,
                )
            }
            (ExitPolicy::Refuse(code), _) => (code, 0, 0),
            (ExitPolicy::Silent, _) => (ResultCode::NetworkFailure, 0, 0),
        };
        Response::Map {
            proto,
            result_code,
            epoch_secs: 1000,
            internal_port,
            external_port,
            lifetime_secs: granted,
            rate_limit: None,
        }
    }
}

/// An authoriser over a table the test edits: a port listed with `Some`
/// owner is allowed, and stays owned while the table still says so.
#[derive(Clone, Default)]
pub(crate) struct TableAuthorizer {
    pub(crate) owners: Arc<Mutex<HashMap<u16, u32>>>,
    pub(crate) authorize_calls: Arc<AtomicUsize>,
    pub(crate) triggers: Arc<Mutex<Vec<Trigger>>>,
    /// Ports asked about, in the order asked.
    pub(crate) asked: Arc<Mutex<Vec<u16>>>,
}

impl TableAuthorizer {
    pub(crate) fn allowing(ports: &[u16]) -> Self {
        let auth = Self::default();
        for (owner, port) in ports.iter().enumerate() {
            auth.owners
                .lock()
                .insert(*port, u32::try_from(owner).unwrap_or(0) + 1);
        }
        auth
    }

    pub(crate) fn calls(&self) -> usize {
        self.authorize_calls.load(Ordering::SeqCst)
    }
}

impl Authorizer for TableAuthorizer {
    type Owner = u32;

    fn authorize(
        &self,
        port: LocalPort,
        trigger: Trigger,
    ) -> impl Future<Output = Option<u32>> + Send {
        self.authorize_calls.fetch_add(1, Ordering::SeqCst);
        self.triggers.lock().push(trigger);
        self.asked.lock().push(port.get());
        let owner = self.owners.lock().get(&port.get()).copied();
        async move { owner }
    }

    fn still_owned(&self, port: LocalPort, owner: &u32) -> impl Future<Output = bool> + Send {
        let owned = self.owners.lock().get(&port.get()) == Some(owner);
        async move { owned }
    }
}

/// A budget of entitlement slots; a slot returns to it when dropped.
#[derive(Clone)]
pub(crate) struct Budget {
    pub(crate) free: Arc<AtomicUsize>,
    pub(crate) refused: Arc<AtomicUsize>,
    next: Arc<AtomicUsize>,
    /// A slot given back panics: the release task that drops it dies.
    pub(crate) panic_on_return: Arc<std::sync::atomic::AtomicBool>,
}

impl Budget {
    pub(crate) fn new(slots: usize) -> Self {
        Self {
            free: Arc::new(AtomicUsize::new(slots)),
            refused: Arc::default(),
            next: Arc::default(),
            panic_on_return: Arc::default(),
        }
    }

    pub(crate) fn free(&self) -> usize {
        self.free.load(Ordering::SeqCst)
    }
}

pub(crate) struct Slot {
    budget: Budget,
    index: usize,
}

impl EntitlementSlot for Slot {
    fn credential(&self) -> Option<Vec<u8>> {
        Some(format!("slot-{}", self.index).into_bytes())
    }

    fn refused(&self) {
        self.budget.refused.fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.budget.free.fetch_add(1, Ordering::SeqCst);
        assert!(
            !self.budget.panic_on_return.load(Ordering::SeqCst),
            "a release task dies"
        );
    }
}

impl SlotProvider for Budget {
    type Slot = Slot;

    fn acquire(&self) -> Option<Slot> {
        self.free
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .ok()?;
        Some(Slot {
            budget: self.clone(),
            index: self.next.fetch_add(1, Ordering::SeqCst),
        })
    }
}

/// Polls `cond` every 10 ms of (possibly paused) time, up to `limit`.
pub(crate) async fn eventually(limit: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    cond()
}

/// What the deployer learns, rebuilt from the lease table and the refusals
/// the way an integration would: a lease seen granted, a lease seen ended,
/// a requested port refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConsentEvent {
    Mapped {
        port: LocalPort,
        external_port: u16,
    },
    Unmapped {
        port: LocalPort,
        reason: UnmapReason,
    },
    Refused {
        port: LocalPort,
        reason: RefusalReason,
    },
}

pub(crate) struct EventStream {
    leases: watch::Receiver<LeaseTable>,
    refusals: mpsc::Receiver<Refusal>,
    refusals_open: bool,
    last: LeaseTable,
    pending: std::collections::VecDeque<ConsentEvent>,
}

impl EventStream {
    pub(crate) fn new(
        leases: watch::Receiver<LeaseTable>,
        refusals: mpsc::Receiver<Refusal>,
    ) -> Self {
        Self {
            leases,
            refusals,
            refusals_open: true,
            last: LeaseTable::default(),
            pending: std::collections::VecDeque::new(),
        }
    }

    /// Another view of the lease table, for a test that reads it directly.
    pub(crate) fn leases(&self) -> watch::Receiver<LeaseTable> {
        self.leases.clone()
    }

    fn absorb(&mut self) {
        let table = self.leases.borrow_and_update().clone();
        for ended in &table.ended {
            if ended.version > self.last.version {
                self.pending.push_back(ConsentEvent::Unmapped {
                    port: ended.port,
                    reason: ended.reason,
                });
            }
        }
        for (port, state) in &table.leases {
            if let LeaseState::Mapped { external_port } = *state
                && self.last.leases.get(port) != Some(state)
            {
                self.pending.push_back(ConsentEvent::Mapped {
                    port: *port,
                    external_port,
                });
            }
        }
        self.last = table;
    }

    fn refused(&mut self, refusal: Refusal) {
        self.pending.push_back(ConsentEvent::Refused {
            port: refusal.port,
            reason: refusal.reason,
        });
    }

    pub(crate) async fn recv(&mut self) -> Option<ConsentEvent> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Some(event);
            }
            tokio::select! {
                changed = self.leases.changed() => {
                    if changed.is_err() {
                        if !self.refusals_open {
                            return None;
                        }
                        // The mapper is gone; what it published last is final.
                        self.absorb();
                        if self.pending.is_empty() {
                            return None;
                        }
                    } else {
                        self.absorb();
                    }
                }
                refusal = self.refusals.recv(), if self.refusals_open => match refusal {
                    Some(refusal) => self.refused(refusal),
                    None => self.refusals_open = false,
                },
            }
        }
    }

    pub(crate) fn try_recv(&mut self) -> Result<ConsentEvent, ()> {
        if self.leases.has_changed().unwrap_or(false) {
            self.absorb();
        }
        while let Ok(refusal) = self.refusals.try_recv() {
            self.refused(refusal);
        }
        self.pending.pop_front().ok_or(())
    }
}
