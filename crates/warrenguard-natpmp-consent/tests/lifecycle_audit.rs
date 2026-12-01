//! Lease findings of the first audit and review: stale session views,
//! dropped lifecycle events, a hanging authoriser, a lease remapped for an
//! owner that left, release ordering, an aborted mapper, the order leases
//! leave in, refusal budgets, and the lifecycle paths the first pass left
//! untested.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use tokio::sync::mpsc;
use warrenguard_natpmp_consent::{
    Authorizer, ConsentConfig, ConsentDevice, ConsentEvent, ConsentHandle, ConsentMapper,
    ConsentPath, LocalPort, RefusalReason, Trigger, TunnelSession, UnmapReason,
};
use warrenguard_natpmp_protocol::{Request, ResultCode};
use warrenguard_transport_core::{FakeTun, PacketDevice};

const LIMIT: Duration = Duration::from_secs(120);

fn session() -> TunnelSession {
    TunnelSession::new(TUNNEL_IP, GATEWAY, 16)
}

fn config() -> ConsentConfig {
    ConsentConfig::default()
        .with_max_leases(2)
        .with_lifetime_secs(600)
        .with_recheck_every(Duration::from_secs(5))
        .with_refusal_cooldown(Duration::from_secs(60))
}

fn grant() -> ExitPolicy {
    ExitPolicy::Grant {
        base: 50_000,
        lifetime_secs: 600,
    }
}

fn port(p: u16) -> LocalPort {
    LocalPort::new(p).expect("nonzero")
}

struct Rig {
    path: ConsentPath,
    tun: FakeTun,
    device: Arc<ConsentDevice<FakeTun>>,
    exit: ScriptedExit,
    budget: Budget,
    handle: Option<ConsentHandle>,
    events: mpsc::Receiver<ConsentEvent>,
    mapper: tokio::task::JoinHandle<()>,
}

/// A running mapper. With `up`, the session is up and the exit runs before
/// the mapper starts; without, the caller brings both up.
fn rig<A: Authorizer>(
    config: ConsentConfig,
    auth: A,
    budget: Budget,
    policy: ExitPolicy,
    up: bool,
) -> Rig {
    let (path, observations) = ConsentPath::new();
    path.set_observing(true);
    let tun = FakeTun::new();
    let device = Arc::new(path.wrap(tun.clone()));
    let exit = ScriptedExit::new(policy);
    if up {
        path.session_up(session());
        exit.spawn(Arc::clone(&device));
    }
    let (mapper, handle, events) =
        ConsentMapper::new(config, &path, observations, auth, budget.clone())
            .expect("a valid configuration");
    let mapper = tokio::spawn(mapper.run());
    Rig {
        path,
        tun,
        device,
        exit,
        budget,
        handle: Some(handle),
        events,
        mapper,
    }
}

impl Rig {
    fn handle(&self) -> &ConsentHandle {
        self.handle.as_ref().expect("handle kept")
    }

    fn app_sends_from(&self, p: u16) {
        self.tun.inject_inbound(udp(
            from_tunnel(p),
            std::net::SocketAddrV4::new(PEER, 443),
            b"hello",
        ));
    }

    async fn next_event(&mut self) -> Option<ConsentEvent> {
        tokio::time::timeout(LIMIT, self.events.recv())
            .await
            .ok()
            .flatten()
    }

    /// Lets every ready task run, at the current paused instant.
    async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    fn lifetimes_for(&self, p: u16) -> Vec<u32> {
        self.exit
            .maps_for(p)
            .iter()
            .map(|r| match r.request {
                Request::Map { lifetime_secs, .. } => lifetime_secs,
                Request::ExternalAddress => u32::MAX,
            })
            .collect()
    }
}

/// Never answers for one port; otherwise the table decides.
#[derive(Clone)]
struct HangsFor {
    table: TableAuthorizer,
    hang: u16,
}

impl Authorizer for HangsFor {
    type Owner = u32;

    fn authorize(
        &self,
        p: LocalPort,
        trigger: Trigger,
    ) -> impl Future<Output = Option<u32>> + Send {
        let hang = p.get() == self.hang;
        let answer = self.table.authorize(p, trigger);
        async move {
            if hang {
                std::future::pending::<()>().await;
            }
            answer.await
        }
    }

    fn still_owned(&self, p: LocalPort, owner: &u32) -> impl Future<Output = bool> + Send {
        self.table.still_owned(p, owner)
    }
}

#[tokio::test(start_paused = true)]
async fn an_observation_made_before_the_mapper_saw_the_session_still_gets_its_lease() {
    for round in 0..12 {
        let mut rig = rig(
            config(),
            TableAuthorizer::allowing(&[47_001]),
            Budget::new(5),
            grant(),
            false,
        );
        rig.settle().await;

        // Up, a packet, and its report, all before the mapper runs again.
        rig.path.session_up(session());
        rig.app_sends_from(47_001);
        let first = rig.device.recv().await.expect("uplink");
        rig.exit.host_uplink.lock().push(first);
        rig.exit.spawn(Arc::clone(&rig.device));

        assert!(
            matches!(rig.next_event().await, Some(ConsentEvent::Mapped { .. })),
            "round {round}: a report racing the session change must not be lost for the session"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_made_before_the_mapper_saw_the_session_is_served() {
    for round in 0..12 {
        let mut rig = rig(
            config(),
            TableAuthorizer::allowing(&[47_001]),
            Budget::new(5),
            grant(),
            false,
        );
        rig.settle().await;
        rig.path.session_up(session());
        rig.exit.spawn(Arc::clone(&rig.device));
        rig.handle().request(port(47_001)).expect("queued");
        assert!(
            matches!(rig.next_event().await, Some(ConsentEvent::Mapped { .. })),
            "round {round}: a request racing the session change is not a request without a tunnel"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_first_packet_refusal_is_counted_and_never_emitted() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[]),
        Budget::new(5),
        grant(),
        true,
    );
    rig.app_sends_from(47_001);
    rig.settle().await;
    assert!(
        rig.events.try_recv().is_err(),
        "a socket the user never asked about makes no event"
    );
    assert_eq!(rig.handle().counters().not_authorized, 1);
}

#[tokio::test(start_paused = true)]
async fn a_mapping_is_announced_even_when_refusals_filled_the_event_queue() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001]),
        Budget::new(5),
        grant(),
        true,
    );
    for p in 40_000..40_100 {
        // Explicit requests for ports nobody may map: each one is announced.
        while rig.handle().request(port(p)).is_err() {
            rig.settle().await;
        }
    }
    // Past the examination limit's refill, with the queue still full.
    tokio::time::sleep(Duration::from_secs(10)).await;
    rig.app_sends_from(47_001);
    rig.settle().await;

    let mut mapped = false;
    while let Ok(event) = rig.events.try_recv() {
        mapped |= matches!(event, ConsentEvent::Mapped { .. });
        if !mapped {
            rig.settle().await;
        }
    }
    for _ in 0..10 {
        rig.settle().await;
        while let Ok(event) = rig.events.try_recv() {
            mapped |= matches!(event, ConsentEvent::Mapped { .. });
        }
    }
    assert!(
        mapped,
        "a lifecycle event must never be dropped like a refusal"
    );
}

#[tokio::test(start_paused = true)]
async fn a_hanging_authoriser_refuses_by_timeout_and_never_stalls_the_mapper() {
    let auth = HangsFor {
        table: TableAuthorizer::allowing(&[47_002]),
        hang: 47_001,
    };
    let mut rig = rig(config(), auth, Budget::new(5), grant(), true);
    rig.app_sends_from(47_001);
    rig.settle().await;
    rig.app_sends_from(47_002);
    assert!(
        matches!(rig.next_event().await, Some(ConsentEvent::Mapped { .. })),
        "an authoriser that never answers must cost one timeout, then a refusal"
    );
    assert!(rig.exit.maps_for(47_001).is_empty());
}

#[tokio::test(start_paused = true)]
async fn a_lease_whose_owner_left_is_not_mapped_on_the_next_exit() {
    let auth = TableAuthorizer::allowing(&[47_001]);
    let mut rig = rig(config(), auth.clone(), Budget::new(5), grant(), true);
    rig.app_sends_from(47_001);
    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Mapped { .. })
    ));

    auth.owners.lock().clear();
    rig.path.exit_changed();

    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Unmapped {
            reason: UnmapReason::OwnerGone,
            ..
        })
    ));
    rig.settle().await;
    assert_eq!(
        rig.lifetimes_for(47_001),
        vec![600],
        "nothing asked of the new exit"
    );
}

#[tokio::test(start_paused = true)]
async fn a_release_then_a_new_lease_of_the_same_port_reach_the_exit_in_order() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001]),
        Budget::new(5),
        grant(),
        true,
    );
    rig.handle().request(port(47_001)).expect("queued");
    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Mapped { .. })
    ));

    rig.handle().release(port(47_001)).expect("queued");
    rig.handle().request(port(47_001)).expect("queued");

    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Unmapped {
            reason: UnmapReason::Released,
            ..
        })
    ));
    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Mapped { .. })
    ));
    rig.settle().await;
    assert_eq!(
        rig.lifetimes_for(47_001),
        vec![600, 0, 600],
        "the delete must reach the exit before the new map, never after it"
    );
}

#[tokio::test(start_paused = true)]
async fn an_aborted_mapper_stops_every_refresh_loop() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001]),
        Budget::new(5),
        grant(),
        true,
    );
    rig.app_sends_from(47_001);
    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Mapped { .. })
    ));
    let before = rig.exit.requests().len();

    rig.mapper.abort();
    tokio::time::sleep(Duration::from_secs(1200)).await;

    assert_eq!(
        rig.exit.requests().len(),
        before,
        "no renewal may leave once the mapper is gone"
    );
}

#[tokio::test(start_paused = true)]
async fn lowering_the_cap_releases_the_newest_leases_first() {
    let auth = TableAuthorizer::allowing(&[47_001, 47_002, 47_003]);
    let mut rig = rig(
        config().with_max_leases(3),
        auth,
        Budget::new(5),
        grant(),
        true,
    );
    for p in [47_001, 47_002, 47_003] {
        rig.handle().request(port(p)).expect("queued");
        assert!(matches!(
            rig.next_event().await,
            Some(ConsentEvent::Mapped { .. })
        ));
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    rig.handle().set_max_leases(1).expect("queued");

    let mut released = Vec::new();
    for _ in 0..2 {
        match rig.next_event().await {
            Some(ConsentEvent::Unmapped {
                port: p,
                reason: UnmapReason::Released,
            }) => released.push(p.get()),
            other => panic!("expected a release, got {other:?}"),
        }
    }
    assert_eq!(released, vec![47_003, 47_002], "newest first");
}

#[tokio::test(start_paused = true)]
async fn dropping_the_handle_releases_every_lease_at_the_exit() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001, 47_002]),
        Budget::new(5),
        grant(),
        true,
    );
    rig.app_sends_from(47_001);
    rig.app_sends_from(47_002);
    for _ in 0..2 {
        assert!(matches!(
            rig.next_event().await,
            Some(ConsentEvent::Mapped { .. })
        ));
    }

    rig.handle = None;

    for _ in 0..2 {
        assert!(matches!(
            rig.next_event().await,
            Some(ConsentEvent::Unmapped {
                reason: UnmapReason::Released,
                ..
            })
        ));
    }
    rig.settle().await;
    for p in [47_001, 47_002] {
        assert_eq!(
            rig.lifetimes_for(p).last(),
            Some(&0),
            "a delete for each lease"
        );
    }
    assert!(eventually(LIMIT, || rig.budget.free() == 5).await);
}

#[tokio::test(start_paused = true)]
async fn a_refused_renewal_ends_the_lease() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001]),
        Budget::new(5),
        grant(),
        true,
    );
    rig.app_sends_from(47_001);
    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Mapped { .. })
    ));
    *rig.exit.policy.lock() = ExitPolicy::Refuse(ResultCode::OutOfResources);
    tokio::time::sleep(Duration::from_secs(301)).await;
    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Unmapped {
            reason: UnmapReason::ExitRefused,
            ..
        })
    ));
    assert!(eventually(LIMIT, || rig.budget.free() == 5).await);
}

#[tokio::test(start_paused = true)]
async fn an_exit_that_never_answers_ends_a_requested_lease_as_unanswered() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001]),
        Budget::new(5),
        ExitPolicy::Silent,
        true,
    );
    rig.handle().request(port(47_001)).expect("queued");
    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Refused {
            reason: RefusalReason::ExitUnanswered,
            ..
        })
    ));
    assert!(eventually(LIMIT, || rig.budget.free() == 5).await);
}

#[tokio::test(start_paused = true)]
async fn a_request_while_the_tunnel_is_down_is_refused_as_such() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001]),
        Budget::new(5),
        grant(),
        false,
    );
    rig.handle().request(port(47_001)).expect("queued");
    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Refused {
            reason: RefusalReason::NoTunnel,
            ..
        })
    ));
}

#[tokio::test(start_paused = true)]
async fn evicting_a_cooldown_at_the_bound_does_not_re_arm_its_port() {
    let auth = TableAuthorizer::allowing(&[]);
    let rig = rig(
        config().with_refusal_cooldown(Duration::from_secs(36_000)),
        auth.clone(),
        Budget::new(5),
        grant(),
        true,
    );
    for p in 40_000..40_257 {
        rig.app_sends_from(p);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let calls = auth.calls();
    assert_eq!(calls, 257, "every refused port examined once");

    // 40_000 was the soonest to expire, so the bound evicted it.
    rig.app_sends_from(40_000);
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        auth.calls(),
        calls,
        "an evicted cooldown must not buy a free re-examination"
    );
}

#[tokio::test(start_paused = true)]
async fn a_burst_of_new_ports_is_examined_at_a_bounded_rate() {
    let auth = TableAuthorizer::allowing(&[]);
    let rig = rig(config(), auth.clone(), Budget::new(5), grant(), true);
    for p in 40_000..40_040 {
        rig.app_sends_from(p);
    }
    rig.settle().await;
    assert!(
        auth.calls() <= 8,
        "{} authoriser calls in one instant: a port scan must not drive the authoriser",
        auth.calls()
    );
}

#[tokio::test(start_paused = true)]
async fn lease_starts_are_bounded_per_minute() {
    let ports: Vec<u16> = (47_001..47_011).collect();
    let mut rig = rig(
        config().with_max_leases(16),
        TableAuthorizer::allowing(&ports),
        Budget::new(20),
        grant(),
        true,
    );
    for &p in &ports {
        rig.app_sends_from(p);
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    let mut mapped = 0;
    while let Ok(event) = rig.events.try_recv() {
        mapped += usize::from(matches!(event, ConsentEvent::Mapped { .. }));
    }
    assert!(mapped <= 4, "{mapped} leases started within 20 s");
}

#[tokio::test(start_paused = true)]
async fn an_exit_change_during_an_exchange_maps_on_the_new_exit_only() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001]),
        Budget::new(5),
        ExitPolicy::Silent,
        true,
    );
    rig.handle().request(port(47_001)).expect("queued");
    rig.settle().await;
    assert_eq!(
        rig.lifetimes_for(47_001),
        vec![600],
        "an exchange is in flight"
    );

    *rig.exit.policy.lock() = grant();
    rig.path.exit_changed();

    match rig.next_event().await {
        Some(ConsentEvent::Mapped { external_port, .. }) => assert_eq!(external_port, 50_000),
        other => panic!("expected the new exit's grant, got {other:?}"),
    }
}
