//! The lease half: which sockets get a consenting mapping, for how long, and
//! what a refusal costs.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use warrenguard_natpmp_consent::{
    ConsentConfig, ConsentHandle, ConsentMapper, ConsentPath, LocalPort, MapperParts,
    RefusalReason, Trigger, TunnelSession, UnmapReason,
};
use warrenguard_natpmp_protocol::{Request, ResultCode};
use warrenguard_transport_core::FakeTun;

const LIMIT: Duration = Duration::from_secs(30);

struct Rig {
    path: ConsentPath,
    tun: FakeTun,
    exit: ScriptedExit,
    auth: TableAuthorizer,
    budget: Budget,
    handle: ConsentHandle,
    events: EventStream,
}

fn config() -> ConsentConfig {
    ConsentConfig::default()
        .with_max_leases(2)
        .with_lifetime_secs(600)
        .with_recheck_every(Duration::from_secs(30))
        .with_refusal_cooldown(Duration::from_secs(60))
}

fn rig_with(
    config: ConsentConfig,
    auth: TableAuthorizer,
    budget: Budget,
    policy: ExitPolicy,
) -> Rig {
    let (path, observations) = ConsentPath::new();
    path.session_up(TunnelSession::new(TUNNEL_IP, GATEWAY, 16));
    path.set_observing(true);
    let tun = FakeTun::new();
    let device = Arc::new(path.wrap(tun.clone()));
    let exit = ScriptedExit::new(policy);
    exit.spawn(device);
    let MapperParts {
        mapper,
        handle,
        leases,
        refusals,
        ..
    } = ConsentMapper::new(config, &path, observations, auth.clone(), budget.clone())
        .expect("a valid configuration");
    let events = EventStream::new(leases, refusals);
    tokio::spawn(mapper.run());
    Rig {
        path,
        tun,
        exit,
        auth,
        budget,
        handle,
        events,
    }
}

fn rig(auth: TableAuthorizer) -> Rig {
    rig_with(
        config(),
        auth,
        Budget::new(5),
        ExitPolicy::Grant {
            base: 50_000,
            lifetime_secs: 600,
        },
    )
}

impl Rig {
    /// The host's socket on `port` sends one datagram to the internet.
    fn app_sends_from(&self, port: u16) {
        self.tun.inject_inbound(udp(
            from_tunnel(port),
            std::net::SocketAddrV4::new(PEER, 443),
            b"hello",
        ));
    }

    async fn next_event(&mut self) -> ConsentEvent {
        tokio::time::timeout(LIMIT, self.events.recv())
            .await
            .expect("an event within the limit")
            .expect("the mapper is running")
    }
}

fn port(p: u16) -> LocalPort {
    LocalPort::new(p).expect("nonzero")
}

#[tokio::test(start_paused = true)]
async fn a_first_packet_from_an_authorized_socket_gets_a_consenting_mapping_requested_from_its_own_port()
 {
    let mut rig = rig(TableAuthorizer::allowing(&[47_001]));

    rig.app_sends_from(47_001);

    match rig.next_event().await {
        ConsentEvent::Mapped {
            port: p,
            external_port,
        } => {
            assert_eq!(p, port(47_001));
            assert_eq!(external_port, 50_000);
        }
        other => panic!("expected a mapping, got {other:?}"),
    }
    let maps = rig.exit.maps_for(47_001);
    assert_eq!(maps.len(), 1);
    assert_eq!(
        maps[0].source,
        from_tunnel(47_001),
        "the exit reads consent from the source port: it must be the mapped one"
    );
    assert!(matches!(
        maps[0].request,
        Request::Map {
            proto: warrenguard_natpmp_protocol::MapProto::Udp,
            suggested_external_port: 0,
            lifetime_secs: 600,
            ..
        }
    ));
    assert_eq!(maps[0].credential.as_deref(), Some(b"slot-0".as_slice()));
    assert_eq!(
        rig.budget.free(),
        4,
        "a live lease holds one entitlement slot"
    );
    assert_eq!(*rig.auth.triggers.lock(), vec![Trigger::FirstPacket]);
    assert_eq!(
        rig.exit.host_uplink.lock().len(),
        1,
        "the application's own datagram still reaches the exit untouched"
    );
}

#[tokio::test(start_paused = true)]
async fn a_refused_socket_costs_the_exit_nothing_and_is_not_asked_again_within_the_cooldown() {
    let rig = rig(TableAuthorizer::allowing(&[]));

    rig.app_sends_from(47_001);
    assert!(eventually(LIMIT, || rig.handle.counters().not_authorized == 1).await);
    // The same socket keeps sending; a new socket of the same port too.
    for _ in 0..20 {
        rig.app_sends_from(47_001);
    }
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        rig.auth.calls(),
        1,
        "inside the cooldown the port is not even re-examined"
    );
    assert!(
        rig.exit.requests().is_empty(),
        "a refusal never reaches the exit"
    );

    // A reconnect forgets which ports were seen, not which were refused.
    rig.path.session_down();
    rig.path
        .session_up(TunnelSession::new(TUNNEL_IP, GATEWAY, 16));
    rig.app_sends_from(47_001);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        rig.auth.calls(),
        1,
        "a reconnect does not cut a cooldown short"
    );

    // Past the cooldown, the next packet is examined again.
    tokio::time::sleep(Duration::from_secs(40)).await;
    rig.app_sends_from(47_001);
    assert!(eventually(LIMIT, || rig.auth.calls() == 2).await);
    assert!(rig.exit.requests().is_empty());
}

#[tokio::test(start_paused = true)]
async fn the_lease_cap_refuses_without_asking_the_exit() {
    let mut rig = rig_with(
        config().with_max_leases(1),
        TableAuthorizer::allowing(&[47_001, 47_002]),
        Budget::new(5),
        ExitPolicy::Grant {
            base: 50_000,
            lifetime_secs: 600,
        },
    );
    rig.app_sends_from(47_001);
    assert!(matches!(
        rig.next_event().await,
        ConsentEvent::Mapped { .. }
    ));

    rig.app_sends_from(47_002);
    assert!(eventually(LIMIT, || rig.handle.counters().lease_cap == 1).await);
    rig.handle.request(port(47_002)).expect("queued");
    match rig.next_event().await {
        ConsentEvent::Refused { port: p, reason } => {
            assert_eq!(p, port(47_002));
            assert_eq!(reason, RefusalReason::LeaseCap);
        }
        other => panic!("expected the cap, got {other:?}"),
    }
    assert!(rig.exit.maps_for(47_002).is_empty());
    assert_eq!(rig.budget.free(), 4, "a refused socket takes no slot");
    let counters = rig.handle.counters();
    assert_eq!((counters.leases_started, counters.lease_cap), (1, 2));
}

#[tokio::test(start_paused = true)]
async fn no_entitlement_slot_refuses_without_asking_the_exit() {
    let mut rig = rig_with(
        config(),
        TableAuthorizer::allowing(&[47_001]),
        Budget::new(0),
        ExitPolicy::Grant {
            base: 50_000,
            lifetime_secs: 600,
        },
    );
    rig.handle.request(port(47_001)).expect("queued");
    assert!(matches!(
        rig.next_event().await,
        ConsentEvent::Refused {
            reason: RefusalReason::NoEntitlement,
            ..
        }
    ));
    assert!(rig.exit.requests().is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_socket_whose_owner_is_gone_is_released_from_its_own_port_and_frees_its_slot() {
    let mut rig = rig(TableAuthorizer::allowing(&[47_001]));
    rig.app_sends_from(47_001);
    assert!(matches!(
        rig.next_event().await,
        ConsentEvent::Mapped { .. }
    ));

    // The application exits; the next ownership check says so.
    rig.auth.owners.lock().remove(&47_001);
    tokio::time::sleep(Duration::from_secs(31)).await;

    match rig.next_event().await {
        ConsentEvent::Unmapped { port: p, reason } => {
            assert_eq!(p, port(47_001));
            assert_eq!(reason, UnmapReason::OwnerGone);
        }
        other => panic!("expected the release, got {other:?}"),
    }
    assert!(
        eventually(LIMIT, || rig.exit.maps_for(47_001).iter().any(
            |r| matches!(
                r.request,
                Request::Map {
                    lifetime_secs: 0,
                    ..
                }
            )
        ))
        .await,
        "the exit must be told to delete the mapping"
    );
    let delete = rig
        .exit
        .maps_for(47_001)
        .into_iter()
        .find(|r| {
            matches!(
                r.request,
                Request::Map {
                    lifetime_secs: 0,
                    ..
                }
            )
        })
        .expect("delete");
    assert_eq!(
        delete.source,
        from_tunnel(47_001),
        "the delete leaves from the mapped port too"
    );
    assert!(
        eventually(LIMIT, || rig.budget.free() == 5).await,
        "the slot comes back"
    );

    // A new socket on the same port is examined afresh.
    rig.auth.owners.lock().insert(47_001, 9);
    rig.app_sends_from(47_001);
    assert!(matches!(
        rig.next_event().await,
        ConsentEvent::Mapped { .. }
    ));
}

#[tokio::test(start_paused = true)]
async fn an_explicit_release_deletes_the_mapping_and_frees_the_slot() {
    let mut rig = rig(TableAuthorizer::allowing(&[47_001]));
    rig.handle.request(port(47_001)).expect("queued");
    assert!(matches!(
        rig.next_event().await,
        ConsentEvent::Mapped { .. }
    ));
    assert_eq!(*rig.auth.triggers.lock(), vec![Trigger::Requested]);

    rig.handle.release(port(47_001)).expect("queued");
    assert!(matches!(
        rig.next_event().await,
        ConsentEvent::Unmapped {
            reason: UnmapReason::Released,
            ..
        }
    ));
    assert!(eventually(LIMIT, || rig.budget.free() == 5).await);
}

#[tokio::test(start_paused = true)]
async fn an_exit_change_remaps_every_lease_with_a_server_picked_port() {
    let mut rig = rig(TableAuthorizer::allowing(&[47_001]));
    rig.app_sends_from(47_001);
    assert!(matches!(
        rig.next_event().await,
        ConsentEvent::Mapped {
            external_port: 50_000,
            ..
        }
    ));

    rig.path.exit_changed();

    match rig.next_event().await {
        ConsentEvent::Mapped {
            port: p,
            external_port,
        } => {
            assert_eq!(p, port(47_001));
            assert_eq!(external_port, 50_001, "the new exit's grant is announced");
        }
        other => panic!("expected the remap, got {other:?}"),
    }
    let maps = rig.exit.maps_for(47_001);
    assert_eq!(maps.len(), 2);
    assert!(
        matches!(
            maps[1].request,
            Request::Map {
                suggested_external_port: 0,
                ..
            }
        ),
        "no port follows the user from exit to exit"
    );
    assert_eq!(
        rig.budget.free(),
        4,
        "the lease keeps its one slot across the move"
    );
}

#[tokio::test(start_paused = true)]
async fn the_tunnel_going_down_drops_every_lease_and_frees_every_slot() {
    let mut rig = rig(TableAuthorizer::allowing(&[47_001, 47_002]));
    rig.app_sends_from(47_001);
    rig.app_sends_from(47_002);
    for _ in 0..2 {
        assert!(matches!(
            rig.next_event().await,
            ConsentEvent::Mapped { .. }
        ));
    }
    let before = rig.exit.requests().len();

    rig.path.session_down();

    for _ in 0..2 {
        assert!(matches!(
            rig.next_event().await,
            ConsentEvent::Unmapped {
                reason: UnmapReason::TunnelDown,
                ..
            }
        ));
    }
    assert!(eventually(LIMIT, || rig.budget.free() == 5).await);
    tokio::time::sleep(Duration::from_secs(900)).await;
    assert_eq!(
        rig.exit.requests().len(),
        before,
        "nothing is sent, not even a renewal, once the tunnel is down"
    );
}

#[tokio::test(start_paused = true)]
async fn an_exit_refusal_reports_the_slot_and_cools_the_port() {
    let mut rig = rig_with(
        config(),
        TableAuthorizer::allowing(&[47_001]),
        Budget::new(5),
        ExitPolicy::Refuse(ResultCode::NotAuthorized),
    );
    rig.app_sends_from(47_001);
    assert!(eventually(LIMIT, || rig.handle.counters().exit_refused == 1).await);
    assert_eq!(
        rig.events.try_recv(),
        Ok(ConsentEvent::Unmapped {
            port: port(47_001),
            reason: UnmapReason::ExitRefused,
        }),
        "the lease shown as requesting ends with its reason, and no refusal is sent"
    );
    assert!(rig.events.try_recv().is_err());
    assert_eq!(
        rig.budget.refused.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the application must learn its credential was refused, to move the slot"
    );
    assert!(eventually(LIMIT, || rig.budget.free() == 5).await);
    let asked = rig.exit.requests().len();
    for _ in 0..10 {
        rig.app_sends_from(47_001);
    }
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        rig.exit.requests().len(),
        asked,
        "the refused port is cooled down"
    );
}

#[test]
fn port_zero_is_not_a_local_port() {
    assert!(
        LocalPort::new(0).is_none(),
        "port 0 names no socket, so it can never hold a lease"
    );
    assert_eq!(LocalPort::new(1).map(LocalPort::get), Some(1));
}

#[test]
fn renderings_never_name_a_port() {
    let p = port(47_001);
    let mut table = warrenguard_natpmp_consent::LeaseTable::default();
    table.leases.insert(
        p,
        warrenguard_natpmp_consent::LeaseState::Mapped {
            external_port: 50_123,
        },
    );
    let session = TunnelSession::new(TUNNEL_IP, GATEWAY, 16);
    let state = warrenguard_natpmp_consent::LeaseState::Mapped {
        external_port: 50_123,
    };
    for rendered in [
        format!("{p:?}"),
        format!("{table:?}"),
        format!("{:?}", table.leases),
        format!("{state:?}"),
        format!("{session:?}"),
    ] {
        for secret in ["47001", "50123", "10.66.3.7", "10.66.0.1"] {
            assert!(
                !rendered.contains(secret),
                "{rendered} renders {secret}: a port or an address is a correlation handle"
            );
        }
    }
}

#[test]
fn a_configuration_the_mapper_cannot_run_with_is_refused_up_front() {
    use warrenguard_natpmp_consent::ConfigError;
    let build = |config: ConsentConfig| {
        let (path, observations) = ConsentPath::new();
        ConsentMapper::new(
            config,
            &path,
            observations,
            TableAuthorizer::allowing(&[]),
            Budget::new(1),
        )
        .map(|_| ())
    };
    assert_eq!(
        build(ConsentConfig::default().with_recheck_every(Duration::ZERO)),
        Err(ConfigError::ZeroRecheck),
        "a zero recheck interval would panic in the timer"
    );
    assert_eq!(
        build(ConsentConfig::default().with_lifetime_secs(0)),
        Err(ConfigError::ZeroLifetime),
        "a zero lifetime asks the exit to delete every mapping it grants"
    );
    assert_eq!(build(ConsentConfig::default()), Ok(()));
}
