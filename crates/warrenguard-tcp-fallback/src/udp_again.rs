//! One more UDP handshake after a race the carrier won late.
//!
//! [`connect_with_fallback`] ends on the TLS-over-TCP carrier for two different
//! networks. On a UDP-hostile one the carrier lands while the UDP arm is still
//! inside its deadline, and the carrier is what that network needs. On a
//! network that was silent for a while (a laptop that slept, an outage, a gap
//! of the path) neither arm hears anything; the UDP arm gives up at its
//! deadline, while the carrier, dialled after the UDP head start, still has
//! time left on its own deadline and keeps resending its SYN, so it lands
//! first when the network answers again inside that time. A session
//! that rides the carrier never returns to UDP by itself (the carrier cannot
//! migrate), and the carrier turns path MTU discovery off, so the whole session
//! keeps the profile's fixed start MTU. On the third bench (2026-12-05) every
//! SDK session redialled across a 40 s or 75 s silence came back on the carrier
//! and stayed there.
//!
//! A carrier win that took at least the UDP deadline tells the two apart only
//! once UDP is asked again: [`connect_with_fallback_then_udp_again`] asks once,
//! within [`UDP_AGAIN_BUDGET`], and keeps the carrier when UDP stays silent.

use std::future::Future;
use std::io;
use std::time::Duration;

use crate::activation::{FallbackError, FallbackPolicy, connect_with_fallback};

/// How long the one extra UDP handshake may take. A handshake to a live exit
/// on a network that answers again takes one round trip plus the exit's
/// processing, far under this; a UDP-blocked network pays it once per late
/// carrier win, never on a carrier that won inside the UDP deadline.
pub const UDP_AGAIN_BUDGET: Duration = Duration::from_millis(1500);

/// [`connect_with_fallback`], then, when the carrier won only after the UDP arm
/// had run out of time, one more UDP handshake (`udp_again`) within
/// [`UDP_AGAIN_BUDGET`]. A UDP answer is returned and the carrier connection is
/// dropped before anything was sent over it; a silent or failed UDP attempt
/// keeps the carrier. `over_carrier` says which arm produced a connection.
///
/// Nothing changes for a dial that fails, for a UDP win, for a carrier that
/// won inside the UDP deadline, or for a disarmed policy: `udp_again` is then
/// never called, and the result arrives when [`connect_with_fallback`]
/// returns it.
///
/// # Errors
/// Those of [`connect_with_fallback`], unchanged: the extra attempt only ever
/// follows a successful dial, and its own failure is never surfaced.
pub async fn connect_with_fallback_then_udp_again<C, U, T, TFut, A, AFut>(
    policy: &FallbackPolicy,
    udp: U,
    tcp: T,
    udp_again: A,
    over_carrier: impl Fn(&C) -> bool,
) -> Result<C, FallbackError>
where
    U: Future<Output = io::Result<C>>,
    T: FnOnce() -> TFut,
    TFut: Future<Output = io::Result<C>>,
    A: FnOnce() -> AFut,
    AFut: Future<Output = io::Result<C>>,
{
    let started = tokio::time::Instant::now();
    let won = connect_with_fallback(policy, udp, tcp).await?;
    if !over_carrier(&won) || started.elapsed() < policy.udp_handshake_timeout {
        return Ok(won);
    }
    match tokio::time::timeout(UDP_AGAIN_BUDGET, udp_again()).await {
        Ok(Ok(udp)) if !over_carrier(&udp) => {
            tracing::info!(
                "the carrier won only after the UDP deadline; UDP answered again and carries the session"
            );
            Ok(udp)
        }
        _ => {
            tracing::info!(
                "the carrier won only after the UDP deadline; UDP stayed silent, the session keeps the carrier"
            );
            Ok(won)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// Which arm produced a fake connection.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Arm {
        Udp,
        Carrier,
    }

    type Dial = Pin<Box<dyn Future<Output = io::Result<Arm>>>>;

    fn over_carrier(arm: &Arm) -> bool {
        *arm == Arm::Carrier
    }

    /// A UDP arm that never hears back: the silence of a gap, or blocked UDP.
    async fn silent_udp() -> io::Result<Arm> {
        std::future::pending::<io::Result<Arm>>().await
    }

    /// A carrier whose connect lands `after` it is dialled.
    fn carrier_after(after: Duration) -> impl FnOnce() -> Dial {
        move || {
            Box::pin(async move {
                tokio::time::sleep(after).await;
                Ok(Arm::Carrier)
            })
        }
    }

    /// The extra UDP handshake: counted, answering `answer` after `after`.
    fn udp_again(
        calls: &Arc<AtomicUsize>,
        after: Duration,
        answer: io::Result<Arm>,
    ) -> impl FnOnce() -> Dial {
        let calls = Arc::clone(calls);
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                tokio::time::sleep(after).await;
                answer
            })
        }
    }

    /// How long after its dial a late carrier lands: past the UDP deadline
    /// (counted from the race's start, the head start earlier), inside the
    /// carrier's own deadline.
    const LATE: Duration = Duration::from_millis(4_800);

    /// An extra UDP handshake that never answers.
    fn udp_again_silent(calls: &Arc<AtomicUsize>) -> impl FnOnce() -> Dial {
        let calls = Arc::clone(calls);
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            Box::pin(silent_udp())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_carrier_that_wins_only_after_the_udp_arm_gave_up_is_followed_by_one_more_udp_attempt_and_udp_is_kept_if_it_answers()
     {
        // A silence: neither arm hears anything until the network answers
        // again, past the UDP deadline, when the carrier's retried SYN lands.
        // UDP answers the very next handshake.
        let calls = Arc::new(AtomicUsize::new(0));
        let won = connect_with_fallback_then_udp_again(
            &FallbackPolicy::enabled(),
            silent_udp(),
            carrier_after(LATE),
            udp_again(&calls, Duration::from_millis(30), Ok(Arm::Udp)),
            over_carrier,
        )
        .await
        .expect("the dial completes");
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one more UDP handshake");
        assert_eq!(
            won,
            Arm::Udp,
            "UDP answered again: the session must not stay on the carrier"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_carrier_win_is_kept_when_udp_stays_silent_after_one_bounded_try() {
        let calls = Arc::new(AtomicUsize::new(0));
        let start = tokio::time::Instant::now();
        let carrier_lands = FallbackPolicy::enabled().tcp_race_delay + LATE;
        let won = connect_with_fallback_then_udp_again(
            &FallbackPolicy::enabled(),
            silent_udp(),
            carrier_after(LATE),
            udp_again_silent(&calls),
            over_carrier,
        )
        .await
        .expect("the carrier stays");
        assert_eq!(won, Arm::Carrier);
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one try, not a loop");
        assert_eq!(
            start.elapsed(),
            carrier_lands + UDP_AGAIN_BUDGET,
            "the try costs its budget and nothing more"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_extra_udp_handshake_keeps_the_carrier_at_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let start = tokio::time::Instant::now();
        let won = connect_with_fallback_then_udp_again(
            &FallbackPolicy::enabled(),
            silent_udp(),
            carrier_after(LATE),
            udp_again(
                &calls,
                Duration::from_millis(10),
                Err(io::Error::other("udp quic handshake failed")),
            ),
            over_carrier,
        )
        .await
        .expect("the carrier stays");
        assert_eq!(won, Arm::Carrier);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            start.elapsed(),
            FallbackPolicy::enabled().tcp_race_delay + LATE + Duration::from_millis(10)
        );
    }

    /// The carrier's own use: UDP is blocked and the carrier lands while the
    /// UDP arm is still inside its deadline. It must be taken exactly when the
    /// plain race takes it, with no UDP handshake added.
    #[tokio::test(start_paused = true)]
    async fn a_udp_hostile_network_gets_its_carrier_at_the_same_speed() {
        let policy = FallbackPolicy::enabled();
        let carrier_rtt = Duration::from_millis(600);

        let start = tokio::time::Instant::now();
        let plain = connect_with_fallback(&policy, silent_udp(), carrier_after(carrier_rtt))
            .await
            .expect("the plain race takes the carrier");
        let plain_elapsed = start.elapsed();

        let calls = Arc::new(AtomicUsize::new(0));
        let start = tokio::time::Instant::now();
        let won = connect_with_fallback_then_udp_again(
            &policy,
            silent_udp(),
            carrier_after(carrier_rtt),
            udp_again(&calls, Duration::ZERO, Ok(Arm::Udp)),
            over_carrier,
        )
        .await
        .expect("the carrier wins");
        assert_eq!(plain, Arm::Carrier);
        assert_eq!(won, Arm::Carrier);
        assert_eq!(calls.load(Ordering::SeqCst), 0, "no UDP handshake added");
        assert_eq!(start.elapsed(), plain_elapsed, "not one instant later");
    }

    /// A dead exit: neither arm ever connects. The failure reaches the caller
    /// (the supervisor's redial and the consumer's failover) exactly when the
    /// plain race reports it, and no UDP handshake is added.
    #[tokio::test(start_paused = true)]
    async fn a_dead_exit_is_reported_exactly_when_the_plain_race_reports_it() {
        let policy = FallbackPolicy::enabled();
        let carrier_gives_up = Duration::from_secs(20);
        let refused = move || -> Dial {
            Box::pin(async move {
                tokio::time::sleep(carrier_gives_up).await;
                Err(io::Error::from(io::ErrorKind::TimedOut))
            })
        };

        let start = tokio::time::Instant::now();
        let plain = connect_with_fallback(&policy, silent_udp(), refused).await;
        let plain_elapsed = start.elapsed();

        let calls = Arc::new(AtomicUsize::new(0));
        let start = tokio::time::Instant::now();
        let result = connect_with_fallback_then_udp_again(
            &policy,
            silent_udp(),
            refused,
            udp_again(&calls, Duration::ZERO, Ok(Arm::Udp)),
            over_carrier,
        )
        .await;
        assert!(matches!(plain, Err(FallbackError::TcpFallbackFailed(_))));
        assert!(matches!(result, Err(FallbackError::TcpFallbackFailed(_))));
        assert_eq!(start.elapsed(), plain_elapsed);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    /// The first node of a failover list answers nothing on either transport:
    /// the dial fails within the race's own bound, from the carrier's deadline,
    /// so the consumer reaches its next candidate no later than without the
    /// extra attempt, which only ever follows a carrier that won.
    #[tokio::test(start_paused = true)]
    async fn a_node_that_answers_nothing_fails_the_dial_within_the_race_bound() {
        let policy = FallbackPolicy::enabled();
        let calls = Arc::new(AtomicUsize::new(0));
        let start = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(600),
            connect_with_fallback_then_udp_again(
                &policy,
                silent_udp(),
                std::future::pending::<io::Result<Arm>>,
                udp_again(&calls, Duration::ZERO, Ok(Arm::Udp)),
                over_carrier,
            ),
        )
        .await
        .expect("the dial ends on its own");
        let Err(FallbackError::TcpFallbackFailed(error)) = result else {
            panic!("no arm answered, so the dial fails");
        };
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            start.elapsed(),
            policy.tcp_race_delay + policy.udp_handshake_timeout
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_udp_win_is_never_tried_again() {
        let calls = Arc::new(AtomicUsize::new(0));
        // Even a UDP win that came late (just under the deadline) is final.
        let udp = async {
            tokio::time::sleep(Duration::from_millis(4900)).await;
            Ok(Arm::Udp)
        };
        let won = connect_with_fallback_then_udp_again(
            &FallbackPolicy::enabled(),
            udp,
            std::future::pending::<io::Result<Arm>>,
            udp_again(&calls, Duration::ZERO, Ok(Arm::Udp)),
            over_carrier,
        )
        .await
        .expect("udp wins");
        assert_eq!(won, Arm::Udp);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    /// Fail-closed: a disarmed policy never constructs the carrier, and the
    /// extra handshake never runs either.
    #[tokio::test(start_paused = true)]
    async fn a_disarmed_policy_adds_no_udp_handshake() {
        let calls = Arc::new(AtomicUsize::new(0));
        let result = connect_with_fallback_then_udp_again(
            &FallbackPolicy::disabled(),
            silent_udp(),
            || async { Ok(Arm::Carrier) },
            udp_again(&calls, Duration::ZERO, Ok(Arm::Udp)),
            over_carrier,
        )
        .await;
        assert!(matches!(
            result,
            Err(FallbackError::UdpTimedOutFallbackDisabled)
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
}
