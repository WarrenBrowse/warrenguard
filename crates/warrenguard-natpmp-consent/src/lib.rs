//! Source-stable port mappings for local sockets, requested from each
//! socket's own port inside the tunnel.
//!
//! An exit that rewrites a mapped socket's source to its forwarded port for
//! every destination does so only when the Map request came from the mapped
//! port itself: the requester proves it holds the socket. A stock
//! peer-to-peer application never sends such a request. This crate sends it
//! on the application's behalf, without touching the host's sockets: the
//! request is written into the tunnel as a crafted IPv4/UDP packet whose
//! source is the tunnel address and the mapped port, and the gateway's answer
//! is taken out of the tunnel before the host sees it.
//!
//! Three pieces, sharing one [`ConsentPath`]:
//!
//! - [`ConsentDevice`], a [`warrenguard_transport_core::PacketDevice`]
//!   decorator over the tunnel device: it injects the requests into the
//!   uplink, takes their answers out of the downlink, passes every other
//!   packet byte-identical, and reports the first UDP packet of each new
//!   source port of the session's address (the per-application trigger).
//! - [`ConsentPath::transport`], a
//!   [`warrenguard_natpmp_client::GatewayTransport`] over that path: any
//!   refresh loop run on it is consenting (a deployer's own fixed-port rule,
//!   for instance).
//! - [`ConsentMapper`], the lease table: for each reported or requested
//!   port, it asks the deployer's [`Authorizer`] and [`SlotProvider`], keeps
//!   a refresh loop alive on the transport, re-confirms the owner
//!   periodically, maps afresh on a new exit and drops everything when the
//!   tunnel goes down.
//!
//! Every queue is bounded and nothing on the datapath ever waits on the
//! mapper. No log line, error or rendering names an address or a port.
//!
//! The decorator sits on the default circuit's device, above any per-app
//! routing: an application routed to another exit gets no mapping from it.
//! A port the deployer keeps mapped by another loop (a fixed-port rule that
//! does not consent) must never be authorised here as well: the exit obeys
//! the latest request, and the two would flip the mapping every cycle.

mod mapper;
mod packet;
mod path;
mod seen;

use std::num::NonZeroU16;

pub use mapper::{
    AUTHORIZE_BURST, AUTHORIZE_PER_SECOND, AUTHORIZER_TIMEOUT, Authorizer, ConfigError,
    ConsentConfig, ConsentHandle, ConsentMapper, DRAIN_EVERY, ENDED_KEPT, EndedLease,
    EntitlementSlot, HandleBusy, LEASE_STARTS_PER_MINUTE, LeaseState, LeaseTable, MAX_LEASES,
    MapperCounters, MapperParts, RELEASE_WAIT_BOUND, REQUEST_BURST, REQUEST_PER_SECOND, Refusal,
    RefusalReason, SlotProvider, Trigger, UnmapReason, WAITING_CAPACITY,
};
pub use path::{ConsentDevice, ConsentPath, Observations, PathCounters, TunnelSession};

/// A local UDP port that names a socket: never 0.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LocalPort(NonZeroU16);

impl LocalPort {
    /// `None` for port 0, which names no socket.
    #[must_use]
    pub const fn new(port: u16) -> Option<Self> {
        match NonZeroU16::new(port) {
            Some(port) => Some(Self(port)),
            None => None,
        }
    }

    /// The port number.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

// A port ties a mapping to a socket and a public port: never rendered.
impl std::fmt::Debug for LocalPort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalPort(..)")
    }
}
