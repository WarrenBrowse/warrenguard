//! How a lease starts, lives and ends: whatever the session view, the
//! deployer's reading pace, the authoriser's speed or a churn of ports, every
//! lease is examined within its budget, confirmed, remapped or deleted, and
//! leaves in a stated order.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use warrenguard_natpmp_consent::{
    Authorizer, ConsentConfig, ConsentDevice, ConsentHandle, ConsentMapper, ConsentPath, LocalPort,
    MapperParts, RefusalReason, Trigger, TunnelSession, UnmapReason,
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
    events: EventStream,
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
    let MapperParts {
        mapper,
        handle,
        leases,
        refusals,
        ..
    } = ConsentMapper::new(config, &path, observations, auth, budget.clone())
        .expect("a valid configuration");
    let events = EventStream::new(leases, refusals);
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

// A mutant that reads the mapper's own copy of the session state instead of
// the datapath's survives this test, and is near-equivalent: the mapper's
// `select!` is biased with the session branch first, so it applies every
// session change it has been told of before it handles a report. On a
// multi-thread runtime a report can still be read in the instant between the
// datapath going up and the watch telling the mapper, which this
// current-thread test cannot produce; `is_up()` reads the datapath's own
// state and closes that instant, so it stays.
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
async fn a_lease_whose_owner_left_is_deleted_not_remapped_on_the_next_exit() {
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
        vec![600, 0],
        "no new map, and a delete in case a request of the old loop already reached the new exit"
    );
    let delete = rig.exit.maps_for(47_001).pop().expect("the delete");
    assert_eq!(
        delete.source,
        from_tunnel(47_001),
        "the delete leaves from the mapped port"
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

// A mutant that removes the cancel from `Lease::drop` survives this test,
// and is equivalent: dropping a `RefreshLoopHandle` drops its cancel sender,
// which the refresh loop already reads as a cancel. The explicit cancel keeps
// that from resting on a side effect of the client crate.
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
    let mut seen = Vec::new();
    while seen.len() < 2 {
        match rig.next_event().await {
            Some(event) => seen.push(event),
            None => break,
        }
    }
    assert!(seen.contains(&ConsentEvent::Unmapped {
        port: port(47_001),
        reason: UnmapReason::ExitUnanswered,
    }));
    assert!(seen.contains(&ConsentEvent::Refused {
        port: port(47_001),
        reason: RefusalReason::ExitUnanswered,
    }));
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

/// Slow to confirm an owner: each `still_owned` takes `delay`.
#[derive(Clone)]
struct SlowOwnership {
    table: TableAuthorizer,
    delay: Duration,
}

impl Authorizer for SlowOwnership {
    type Owner = u32;

    fn authorize(
        &self,
        p: LocalPort,
        trigger: Trigger,
    ) -> impl Future<Output = Option<u32>> + Send {
        self.table.authorize(p, trigger)
    }

    fn still_owned(&self, p: LocalPort, owner: &u32) -> impl Future<Output = bool> + Send {
        let delay = self.delay;
        let answer = self.table.still_owned(p, owner);
        async move {
            tokio::time::sleep(delay).await;
            answer.await
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_deployer_that_never_reads_delays_nothing_the_mapper_enforces() {
    let auth = TableAuthorizer::allowing(&[47_001]);
    // Every renewal moves the public port, so every renewal is news.
    let mut rig = rig(
        config().with_recheck_every(Duration::from_secs(5)),
        auth.clone(),
        Budget::new(5),
        ExitPolicy::Grant {
            base: 50_000,
            lifetime_secs: 2,
        },
        true,
    );
    rig.app_sends_from(47_001);
    // Nobody reads: a hundred renewals' worth of news piles up.
    tokio::time::sleep(Duration::from_secs(100)).await;
    let renewals = rig.lifetimes_for(47_001).len();
    assert!(
        renewals > 64,
        "{renewals} renewals: the scenario must outgrow any event queue"
    );

    auth.owners.lock().clear();
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(
        rig.lifetimes_for(47_001).last(),
        Some(&0),
        "the owner left: the exit must hear the delete whether or not the deployer reads"
    );

    // And a tunnel drop still drops every lease and frees every slot.
    auth.owners.lock().insert(47_002, 2);
    rig.app_sends_from(47_002);
    tokio::time::sleep(Duration::from_secs(3)).await;
    rig.path.session_down();
    assert!(
        eventually(LIMIT, || rig.budget.free() == 5).await,
        "a tunnel drop must free every slot whether or not the deployer reads"
    );
    let _ = &mut rig;
}

#[tokio::test(start_paused = true)]
async fn a_deferred_authorised_port_is_examined_later_whatever_the_cooldown_table_holds() {
    let auth = TableAuthorizer::allowing(&[47_001]);
    let rig = rig(
        config().with_refusal_cooldown(Duration::from_secs(36_000)),
        auth.clone(),
        Budget::new(5),
        grant(),
        true,
    );
    // Fill the refusal table to its bound, at a pace the examination budget
    // allows, so every later entry evicts another.
    for p in 41_000..41_270 {
        rig.app_sends_from(p);
        tokio::time::sleep(Duration::from_millis(600)).await;
    }
    // Spend the examination burst, so the authorised port is only deferred,
    // then defer a few more ports right behind it.
    for p in 40_000..40_010 {
        rig.app_sends_from(p);
    }
    rig.app_sends_from(47_001);
    for p in 42_000..42_010 {
        rig.app_sends_from(p);
    }
    rig.settle().await;
    assert!(
        rig.exit.maps_for(47_001).is_empty(),
        "deferred, not yet examined"
    );

    // The application keeps sending from its socket.
    for _ in 0..30 {
        rig.app_sends_from(47_001);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(
        !rig.exit.maps_for(47_001).is_empty(),
        "a port that was only deferred must be examined again, never silenced"
    );
}

#[tokio::test(start_paused = true)]
async fn an_authorised_port_amid_a_churn_of_sixteen_thousand_ports_is_mapped_within_the_bound() {
    let auth = TableAuthorizer::allowing(&[47_001]);
    let mut rig = rig(config(), auth.clone(), Budget::new(5), grant(), true);
    // Burned ports: bind, send once, close.
    for p in 1_000u16..9_000 {
        rig.app_sends_from(p);
    }
    rig.app_sends_from(47_001);
    for p in 9_000u16..17_000 {
        rig.app_sends_from(p);
    }
    // The application keeps sending, once a second.
    let started = tokio::time::Instant::now();
    let mut mapped = false;
    for _ in 0..40 {
        rig.app_sends_from(47_001);
        tokio::time::sleep(Duration::from_secs(1)).await;
        while let Ok(event) = rig.events.try_recv() {
            mapped |= matches!(event, ConsentEvent::Mapped { .. });
        }
        if mapped {
            break;
        }
    }
    assert!(
        mapped,
        "an authorised application must be mapped within the stated bound after a churn"
    );
    assert!(started.elapsed() <= Duration::from_secs(40));
}

#[tokio::test(start_paused = true)]
async fn an_explicit_request_does_not_wait_behind_the_datapath_examinations() {
    let auth = TableAuthorizer::allowing(&[47_001]);
    let mut rig = rig(config(), auth.clone(), Budget::new(5), grant(), true);
    for p in 40_000..40_040 {
        rig.app_sends_from(p);
    }
    rig.settle().await;
    rig.handle().request(port(47_001)).expect("queued");
    assert!(
        matches!(rig.next_event().await, Some(ConsentEvent::Mapped { .. })),
        "the deployer's own requests have their own budget"
    );
}

#[tokio::test(start_paused = true)]
async fn an_exit_change_confirms_every_owner_concurrently() {
    let ports = [47_001, 47_002, 47_003, 47_004];
    let auth = SlowOwnership {
        table: TableAuthorizer::allowing(&ports),
        delay: Duration::from_millis(1500),
    };
    let mut rig = rig(
        config()
            .with_max_leases(4)
            .with_recheck_every(Duration::from_secs(3600)),
        auth,
        Budget::new(5),
        grant(),
        true,
    );
    for p in ports {
        rig.handle().request(port(p)).expect("queued");
        assert!(matches!(
            rig.next_event().await,
            Some(ConsentEvent::Mapped { .. })
        ));
    }

    rig.path.exit_changed();
    tokio::time::sleep(Duration::from_millis(2500)).await;

    for p in ports {
        assert_eq!(
            rig.lifetimes_for(p).len(),
            2,
            "every lease must be confirmed and remapped within one authoriser delay, not four"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_takes_a_port_out_of_the_waiting_list_and_examines_it_at_once() {
    let auth = TableAuthorizer::allowing(&[47_001]);
    let mut rig = rig(config(), auth, Budget::new(5), grant(), true);
    // The application sends from its port amid 40 new ports, so its report
    // waits behind a dozen others.
    for p in 40_000..40_020 {
        rig.app_sends_from(p);
    }
    rig.app_sends_from(47_001);
    for p in 40_020..40_040 {
        rig.app_sends_from(p);
    }
    rig.settle().await;
    assert!(rig.exit.maps_for(47_001).is_empty(), "waiting its turn");

    rig.handle().request(port(47_001)).expect("queued");
    let mapped = tokio::time::timeout(Duration::from_secs(2), rig.next_event()).await;
    assert!(
        matches!(mapped, Ok(Some(ConsentEvent::Mapped { .. }))),
        "the guaranteed path must not be swallowed by the waiting list"
    );
}

// The bucket refills continuously and the waiting list drains on a tick, so
// between a token's return and the next tick a newcomer finds a token while a
// port is still waiting. With the burst spent at 100 ms the token is back at
// 600 ms (two per second) and the next drain runs at 750 ms (every 250 ms
// from the start): a first packet at 650 ms is that newcomer.
#[tokio::test(start_paused = true)]
async fn postponed_first_packets_are_examined_strictly_in_arrival_order() {
    let auth = TableAuthorizer::allowing(&[]);
    let rig = rig(config(), auth.clone(), Budget::new(5), grant(), true);
    let start = tokio::time::Instant::now();

    tokio::time::sleep_until(start + Duration::from_millis(100)).await;
    for p in 40_000..40_008 {
        rig.app_sends_from(p);
    }
    rig.app_sends_from(40_050);
    rig.settle().await;
    assert!(
        !auth.asked.lock().contains(&40_050),
        "the burst is spent: the ninth port waits"
    );

    tokio::time::sleep_until(start + Duration::from_millis(650)).await;
    rig.app_sends_from(40_060);
    rig.settle().await;
    tokio::time::sleep(Duration::from_secs(5)).await;

    let asked = auth.asked.lock().clone();
    let waited = asked.iter().position(|p| *p == 40_050).expect("examined");
    let newcomer = asked.iter().position(|p| *p == 40_060).expect("examined");
    assert!(
        waited < newcomer,
        "a newcomer must never take a token ahead of a waiting port: {asked:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_lease_the_exit_refused_before_it_was_mapped_is_recorded_as_ended() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001]),
        Budget::new(5),
        ExitPolicy::Refuse(ResultCode::NotAuthorized),
        true,
    );
    rig.app_sends_from(47_001);
    assert!(
        matches!(
            rig.next_event().await,
            Some(ConsentEvent::Unmapped {
                reason: UnmapReason::ExitRefused,
                ..
            })
        ),
        "the table must say why the lease it showed is gone"
    );
}

// A teardown awaits the mapper after dropping its handles: the mapper must
// not return before the deletes it sent are through, or the session that
// carries them is torn down under them.
#[tokio::test(start_paused = true)]
async fn the_mapper_returns_only_once_its_deletes_are_through() {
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
    *rig.exit.policy.lock() = ExitPolicy::Silent;
    let deletes_before = rig.lifetimes_for(47_001).len();

    rig.handle = None;
    let started = tokio::time::Instant::now();
    tokio::time::timeout(LIMIT, &mut rig.mapper)
        .await
        .expect("the mapper ends")
        .expect("no panic");

    assert!(
        rig.lifetimes_for(47_001).len() > deletes_before,
        "the delete left before the mapper returned"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(warrenguard_natpmp_client::INITIAL_TIMEOUT_MS),
        "it waited for the unanswered delete"
    );
    assert_eq!(rig.budget.free(), 5, "the slot is back when it returns");
}

// A port being released is in the table until its deletes are through, and
// so is its slot: whoever waits for the port or a slot watches that.
#[tokio::test(start_paused = true)]
async fn a_port_being_released_is_listed_until_its_deletes_are_through() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001]),
        Budget::new(5),
        grant(),
        true,
    );
    let mut table = rig.events.leases();
    rig.app_sends_from(47_001);
    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Mapped { .. })
    ));
    *rig.exit.policy.lock() = ExitPolicy::Silent;

    rig.handle().release(port(47_001)).expect("queued");
    rig.settle().await;
    let releasing = table.borrow_and_update().releasing.clone();
    assert!(
        releasing.contains(&port(47_001)),
        "listed while its delete waits"
    );
    assert_eq!(rig.budget.free(), 4, "and its slot is still held");

    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        table.borrow_and_update().releasing.contains(&port(47_001)),
        "the delete is sent again"
    );
    assert_eq!(rig.budget.free(), 4, "with its slot still held");
    tokio::time::sleep(warrenguard_natpmp_client::RELEASE_RETRY_BUDGET).await;
    assert!(table.borrow_and_update().releasing.is_empty());
    assert_eq!(rig.budget.free(), 5);
}

// Every slot full and the deletes unanswered: the released lease's slot,
// and the entitlement it presents, back no other mapping while the old one
// may still stand at the exit, until the retries are over.
#[tokio::test(start_paused = true)]
async fn a_slot_whose_deletes_go_unanswered_backs_no_other_mapping_before_the_bound() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001, 47_002]),
        Budget::new(1),
        grant(),
        true,
    );
    rig.app_sends_from(47_001);
    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Mapped { .. })
    ));
    rig.exit
        .lose_deletes
        .store(usize::MAX, std::sync::atomic::Ordering::SeqCst);

    let released = tokio::time::Instant::now();
    rig.handle().release(port(47_001)).expect("queued");
    // Past the first delete's window, while it is sent again.
    tokio::time::sleep(Duration::from_millis(400)).await;
    rig.handle().request(port(47_002)).expect("queued");
    rig.settle().await;
    assert!(
        rig.exit.maps_for(47_002).is_empty(),
        "no mapping on the slot before the bound"
    );
    assert_eq!(rig.budget.free(), 0, "the slot is still the old lease's");

    tokio::time::sleep_until(
        released
            + Duration::from_millis(warrenguard_natpmp_client::INITIAL_TIMEOUT_MS)
            + warrenguard_natpmp_client::RELEASE_RETRY_BUDGET
            + Duration::from_millis(100),
    )
    .await;
    assert_eq!(rig.budget.free(), 1, "back once the retries are over");
}

// A lease released while the tunnel stays up whose first delete is lost: the
// delete is sent again and answered, the mapping is gone within the
// retries' first window, and the mapper serves another port meanwhile.
#[tokio::test(start_paused = true)]
async fn a_lost_delete_is_sent_again_while_the_mapper_goes_on() {
    let mut rig = rig(
        config(),
        TableAuthorizer::allowing(&[47_001, 47_002]),
        Budget::new(5),
        grant(),
        true,
    );
    let mut table = rig.events.leases();
    rig.app_sends_from(47_001);
    assert!(matches!(
        rig.next_event().await,
        Some(ConsentEvent::Mapped { .. })
    ));
    rig.exit
        .lose_deletes
        .store(1, std::sync::atomic::Ordering::SeqCst);

    let started = tokio::time::Instant::now();
    rig.handle().release(port(47_001)).expect("queued");
    rig.handle().request(port(47_002)).expect("queued");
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
    assert!(
        table.borrow_and_update().releasing.contains(&port(47_001)),
        "the other port was served while the first delete waited"
    );

    assert!(
        eventually(Duration::from_secs(1), || table
            .borrow_and_update()
            .releasing
            .is_empty())
        .await
    );
    assert_eq!(
        rig.lifetimes_for(47_001),
        vec![600, 0, 0],
        "sent again once"
    );
    assert!(
        started.elapsed() <= Duration::from_millis(600),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(rig.budget.free(), 4, "only the other port holds a slot");
}

// A teardown while a delete is being sent again: the retries stop and the
// mapper returns within the time a single release takes.
#[tokio::test(start_paused = true)]
async fn a_teardown_cuts_the_retries_of_a_delete() {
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
    *rig.exit.policy.lock() = ExitPolicy::Silent;
    rig.handle().release(port(47_001)).expect("queued");
    // Past the first attempt's window: the delete is being sent again.
    tokio::time::sleep(Duration::from_millis(400)).await;

    rig.handle = None;
    let started = tokio::time::Instant::now();
    tokio::time::timeout(LIMIT, &mut rig.mapper)
        .await
        .expect("the mapper ends")
        .expect("no panic");
    assert!(
        started.elapsed() <= warrenguard_natpmp_client::RELEASE_BUDGET,
        "{:?}",
        started.elapsed()
    );
}

// A release task that dies never says it is done: the mapper still returns,
// within the time a release may take.
#[tokio::test(start_paused = true)]
async fn the_mapper_returns_even_when_a_release_task_dies() {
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
    rig.budget
        .panic_on_return
        .store(true, std::sync::atomic::Ordering::SeqCst);

    rig.handle = None;
    let bound = warrenguard_natpmp_consent::RELEASE_WAIT_BOUND + Duration::from_millis(100);
    tokio::time::timeout(bound, &mut rig.mapper)
        .await
        .expect("the mapper ends within its bound")
        .expect("no panic in the mapper itself");
}
