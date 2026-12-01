//! No log line the consent path emits, at any level, names an address or a
//! port: a mapping's local and public ports and the tunnel address are
//! correlation handles.

mod common;

use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use parking_lot::Mutex;
use warrenguard_natpmp_consent::{
    ConsentConfig, ConsentMapper, ConsentPath, LocalPort, MapperParts, TunnelSession,
};
use warrenguard_natpmp_protocol::ResultCode;
use warrenguard_transport_core::FakeTun;

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(start_paused = true)]
async fn a_full_lifecycle_logs_no_address_and_no_port() {
    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let (path, observations) = ConsentPath::new();
    path.session_up(TunnelSession::new(TUNNEL_IP, GATEWAY, 16));
    path.set_observing(true);
    let tun = FakeTun::new();
    let device = Arc::new(path.wrap(tun.clone()));
    let exit = ScriptedExit::new(ExitPolicy::Grant {
        base: 50_000,
        lifetime_secs: 600,
    });
    exit.spawn(device);
    let auth = TableAuthorizer::allowing(&[47_001]);
    let MapperParts {
        mapper,
        handle,
        leases,
        refusals,
        ..
    } = ConsentMapper::new(
        ConsentConfig::default(),
        &path,
        observations,
        auth.clone(),
        Budget::new(5),
    )
    .expect("a valid configuration");
    let leases_seen = leases.clone();
    let mut events = EventStream::new(leases, refusals);
    tokio::spawn(mapper.run());

    // Mapped, renewed, refused, moved to another exit, refused by it,
    // released by its owner, and the tunnel dropped.
    tun.inject_inbound(udp(
        from_tunnel(47_001),
        std::net::SocketAddrV4::new(PEER, 443),
        b"x",
    ));
    assert!(matches!(
        next(&mut events).await,
        Some(ConsentEvent::Mapped { .. })
    ));
    tokio::time::sleep(Duration::from_secs(400)).await;
    tun.inject_inbound(udp(
        from_tunnel(47_002),
        std::net::SocketAddrV4::new(PEER, 443),
        b"x",
    ));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(
        handle.counters().not_authorized,
        1,
        "the second socket is refused"
    );
    // The scripted exit moved the port on renewal: drain that announcement.
    while events.try_recv().is_ok() {}
    *exit.policy.lock() = ExitPolicy::Refuse(ResultCode::OutOfResources);
    path.exit_changed();
    assert!(next(&mut events).await.is_some());
    auth.owners.lock().insert(47_003, 3);
    *exit.policy.lock() = ExitPolicy::Grant {
        base: 51_000,
        lifetime_secs: 600,
    };
    handle
        .request(LocalPort::new(47_003).expect("nonzero"))
        .expect("queued");
    assert!(matches!(
        next(&mut events).await,
        Some(ConsentEvent::Mapped { .. })
    ));
    auth.owners.lock().clear();
    tokio::time::sleep(Duration::from_secs(31)).await;
    assert!(next(&mut events).await.is_some());
    path.session_down();
    tokio::time::sleep(Duration::from_secs(5)).await;

    // What a deployer would log of the table it reads must not name a port.
    let table = leases_seen.borrow().clone();
    tracing::info!(?table, leases = ?table.leases, ended = ?table.ended, "lease table");
    let logged = String::from_utf8_lossy(&captured.0.lock()).into_owned();
    assert!(
        !logged.is_empty(),
        "the lifecycle must log something, or this test proves nothing"
    );
    for secret in [
        "47001",
        "47002",
        "47003",
        "50000",
        "50001",
        "51000",
        "10.66.3.7",
        "10.66.0.1",
    ] {
        assert!(
            !logged.contains(secret),
            "a log line names {secret}:\n{logged}"
        );
    }
}

async fn next(events: &mut EventStream) -> Option<ConsentEvent> {
    tokio::time::timeout(Duration::from_secs(60), events.recv())
        .await
        .ok()
        .flatten()
}
