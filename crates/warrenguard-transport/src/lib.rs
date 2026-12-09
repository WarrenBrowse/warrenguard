//! WarrenGuard client transport: the initiator-side tunnel datapath built on the
//! shared engine primitives. Holds the multihop QUIC client
//! ([`multihop::MultiHopClient`]) and its bonded session ([`bundle::MultiHopBundle`]),
//! the supervised reconnecting pump, and the per-platform TUN device backends
//! (real utun/`/dev/net/tun`, Android `VpnService` fd, iOS `NEPacketTunnelFlow`).

#[cfg(target_os = "android")]
mod android_tun;
pub mod bench;
pub mod bundle;
// Reusable in-tunnel egress-liveness probe (the single liveness home): a
// transport-agnostic scheduler plus a TUN-routed datapath probe, so every
// client detects "QUIC alive but exit forwards nothing" with the same debounce
// and escalation semantics instead of reimplementing them.
// The seal and key-exchange floors a client dials under, raised by signed
// documents and read on every dial.
mod client_floors;
// Single home of the client drain-reaction anti-stampede policy (ADR 36):
// the advisory type plus the jitter/cooldown/avoid-TTL decisions every client
// tier consumes instead of re-deciding its own constants.
pub mod drain_policy;
// Single home of the address-family decision: which of a relay's published
// endpoints this host can actually reach, and what to bind for it.
mod dial_target;
pub mod egress_probe;
pub mod ip_assign;
/// Epoch lease refresh, client side: a session admitted on a token presents
/// a token of each new epoch when its exit asks for one.
pub(crate) mod lease_refresh;
// `ios_tun` is portable (pure tokio + mpsc) so it compiles on every target for
// host-side unit tests; public exposure is gated to iOS below.
mod ios_tun;
// Single home of the QUIC path-migration watchdog: the pure decision loop
// (coalesce route events, verify the migrated path, layered redial/escalate
// fallback) every client surface drives through its own `MigrationIo`
// platform bindings.
pub mod migration_watchdog;
pub mod multi_hop_pump;
pub mod multihop;
pub mod path_health;
// The outer datagram budget after a false black-hole verdict.
#[cfg(test)]
mod black_hole_tests;
// The rotation continuity load measurement against the real exit loop.
#[cfg(test)]
mod rekey_continuity_tests;
// Single home of the "host moved to another network" detection (route/source
// change watcher); consumers react through their own redial machinery.
pub mod network_monitor;
// The node identity a client requires its dialed node to prove in band.
mod node_identity;
pub mod redial_policy;
// Route admission by anchor: the main session's anchor and the route
// sessions admitted on it.
pub mod route_anchor;
#[cfg(unix)]
pub mod socket_protect;
// `real_tun` drives `tun-rs::AsyncDevice`, which has no Android nor iOS backend.
#[cfg(not(any(target_os = "android", target_os = "ios")))]
mod real_tun;
// The system-VPN pump driver installs OS routes (via `warrenguard-route-split`),
// so it is gated behind `system-vpn` to keep the userland SDK closure free of the
// privileged killswitch-os/pfctl deps (SDK purity invariant).
#[cfg(feature = "system-vpn")]
pub mod supervised_pump;
pub mod supervisor;
// Client-side TLS-over-TCP fallback orchestration (anti-censorship datapath):
// decides when a UDP-blocked dial is retried over the carrier. The heavy dial
// logic lives on the multihop client (needs its private config seam); this
// module is the pure policy + cover-config helpers.
mod tcp_fallback;
#[cfg(test)]
mod test_support;
pub mod udp_hostility;

#[cfg(target_os = "android")]
pub use android_tun::AndroidTun;
pub use client_floors::{ClientFloors, SharedClientFloors, SignedFloorOutcome};
pub use dial_target::reachable_entries;
#[cfg(target_os = "ios")]
pub use ios_tun::IosTun;
pub use ip_assign::{IpAssignChannel, IpAssignSpec};
#[cfg(feature = "node-proof")]
pub use node_identity::{NodeIdentities, NodeIdentity};
#[cfg(not(any(target_os = "android", target_os = "ios")))]
pub use real_tun::RealTun;
// The seal floor of `SupervisorConfig::min_suite`, re-exported so a consumer
// setting it does not reach into `warrenguard-multihop`.
pub use warrenguard_multihop::{FloorChange, KemSuite, KemSuiteError, SealFloor};
// The key-exchange floor of `SupervisorConfig::min_tls_kx`, re-exported so a
// consumer setting it does not reach into `warrenguard-tls`.
pub use warrenguard_tls::{KxFloor, KxFloorChange, UnknownKxFloor};
// The engine's supervisor-facing reconnect verdict, re-exported so a consumer
// naming it through the transport crate does not reach into `warrenguard-wire`.
pub use warrenguard_wire::{FatalCause, Retryability};
