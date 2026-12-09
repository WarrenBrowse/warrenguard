//! The exit's seal keys across a rotation: the generation it publishes and,
//! until an overlap deadline, the generation before it.
//!
//! A client seals to the key its last directory carried, and keeps rekeying
//! a live session to it until it fetches the next directory. So an exit that
//! starts serving a new generation keeps opening what was sealed to the
//! previous one until the deadline the operator set, which covers the
//! directory publish and every client's next fetch (warren-core doc 119,
//! the exit seal key rotation runbook).
//!
//! The frames carry no key id: the suite of a frame is its version byte, and
//! which generation it was sealed to is found by opening it. A session is
//! built with the current key first; only when that session does not open
//! the frame, and the previous generation is still inside its overlap, is a
//! second one built with the previous key. The cost is one more
//! decapsulation and one more AEAD check for a frame sealed to the previous
//! key (or a forged one) during the overlap, and nothing after it or on a
//! cached session. The creation budget is spent once per frame, so during
//! the overlap a flood of forged frames costs the exit at most twice the
//! decapsulations it costs outside it.

use std::sync::Arc;
use std::time::SystemTime;

use warrenguard_multihop::{
    ExitId, ExitSession, MultihopError, WarrenKemPrivateKey, WarrenMultihopFrame,
};
#[cfg(feature = "pq-hpke")]
use warrenguard_multihop::{PqExitSession, WarrenMultihopFrameV2, XWingRecipientSecretKey};

/// The previous generation of an exit's seal keys, opened until a deadline.
///
/// Built by the exit binary from the generation before the one it serves.
#[derive(Clone)]
pub struct PreviousSealKeys {
    classical: Arc<WarrenKemPrivateKey>,
    #[cfg(feature = "pq-hpke")]
    post_quantum: Option<Arc<XWingRecipientSecretKey>>,
    until: SystemTime,
}

impl PreviousSealKeys {
    /// The previous classical seal key, opened until `until`.
    #[must_use]
    pub fn new(classical: WarrenKemPrivateKey, until: SystemTime) -> Self {
        Self {
            classical: Arc::new(classical),
            #[cfg(feature = "pq-hpke")]
            post_quantum: None,
            until,
        }
    }

    /// The previous post-quantum seal key, opened until the same deadline.
    #[cfg(feature = "pq-hpke")]
    #[must_use]
    pub fn with_post_quantum(mut self, secret: Arc<XWingRecipientSecretKey>) -> Self {
        self.post_quantum = Some(secret);
        self
    }

    /// The end of the overlap.
    #[must_use]
    pub fn until(&self) -> SystemTime {
        self.until
    }

    fn live_at(&self, now: SystemTime) -> bool {
        now < self.until
    }
}

impl core::fmt::Debug for PreviousSealKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PreviousSealKeys")
            .field("until", &self.until)
            .finish_non_exhaustive()
    }
}

/// The classical (`/v1`) seal key ring of an exit.
pub(crate) struct ClassicalSealKeys {
    current: Arc<WarrenKemPrivateKey>,
    previous: Option<PreviousSealKeys>,
}

impl ClassicalSealKeys {
    pub(crate) fn new(current: WarrenKemPrivateKey) -> Self {
        Self {
            current: Arc::new(current),
            previous: None,
        }
    }

    pub(crate) fn with_previous(&self, previous: PreviousSealKeys) -> Self {
        Self {
            current: self.current.clone(),
            previous: Some(previous),
        }
    }

    /// The previous generation, whatever its deadline.
    #[cfg(feature = "pq-hpke")]
    pub(crate) fn previous(&self) -> Option<&PreviousSealKeys> {
        self.previous.as_ref()
    }

    /// The session `frame` was sealed to, at `now`.
    ///
    /// # Errors
    ///
    /// The [`MultihopError`] of [`ExitSession::new`] for the current key.
    pub(crate) fn session_for(
        &self,
        frame: &WarrenMultihopFrame,
        exit_id: ExitId,
        now: SystemTime,
    ) -> Result<ExitSession, MultihopError> {
        let current = ExitSession::new(&self.current, &frame.encapsulated_key, exit_id)?;
        let Some(previous) = self.previous.as_ref().filter(|p| p.live_at(now)) else {
            return Ok(current);
        };
        if current.open(frame).is_ok() {
            return Ok(current);
        }
        match ExitSession::new(&previous.classical, &frame.encapsulated_key, exit_id) {
            Ok(older) if older.open(frame).is_ok() => Ok(older),
            _ => Ok(current),
        }
    }
}

/// The session a `/v2` setup or rekey frame was sealed to, at `now`: the
/// current key's, or inside the overlap the previous key's when only that
/// one opens the frame.
///
/// # Errors
///
/// The [`MultihopError`] of [`PqExitSession::new`] for the current key.
#[cfg(feature = "pq-hpke")]
pub(crate) fn pq_session_for(
    current: &XWingRecipientSecretKey,
    previous: Option<&PreviousSealKeys>,
    frame: &WarrenMultihopFrameV2,
    exit_id: ExitId,
    now: SystemTime,
) -> Result<PqExitSession, MultihopError> {
    let session = PqExitSession::new(current, &frame.encapsulated_key, &frame.pq_ct, exit_id)?;
    let Some(older_key) = previous
        .filter(|p| p.live_at(now))
        .and_then(|p| p.post_quantum.as_ref())
    else {
        return Ok(session);
    };
    if session.open(frame).is_ok() {
        return Ok(session);
    }
    match PqExitSession::new(older_key, &frame.encapsulated_key, &frame.pq_ct, exit_id) {
        Ok(older) if older.open(frame).is_ok() => Ok(older),
        _ => Ok(session),
    }
}
