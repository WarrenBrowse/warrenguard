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

use super::seal_rotation::SealRotation;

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

/// The session built with the first of `keys` that opens `frame`, or with the
/// first key when none does (the frame then fails to open where it is used).
/// The first key's build error is returned; a later key that does not build
/// is skipped.
fn first_that_opens<K, S>(
    keys: impl IntoIterator<Item = K>,
    build: impl Fn(&K) -> Result<S, MultihopError>,
    opens: impl Fn(&S) -> bool,
) -> Result<S, MultihopError> {
    let mut keys = keys.into_iter().peekable();
    let first = build(&keys.next().ok_or(MultihopError::NoSealKey)?)?;
    // A lone key is not tried: the frame is opened once where it is used.
    if keys.peek().is_none() || opens(&first) {
        return Ok(first);
    }
    Ok(keys
        .filter_map(|k| build(&k).ok())
        .find(|s| opens(s))
        .unwrap_or(first))
}

fn unix_secs(now: SystemTime) -> u64 {
    now.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The classical (`/v1`) seal key ring of an exit.
pub(crate) struct ClassicalSealKeys {
    current: Arc<WarrenKemPrivateKey>,
    previous: Option<PreviousSealKeys>,
    rotation: Option<Arc<SealRotation>>,
}

impl ClassicalSealKeys {
    pub(crate) fn new(current: WarrenKemPrivateKey) -> Self {
        Self {
            current: Arc::new(current),
            previous: None,
            rotation: None,
        }
    }

    pub(crate) fn with_previous(&self, previous: PreviousSealKeys) -> Self {
        Self {
            current: self.current.clone(),
            previous: Some(previous),
            rotation: self.rotation.clone(),
        }
    }

    pub(crate) fn with_rotation(&self, rotation: Arc<SealRotation>) -> Self {
        Self {
            current: self.current.clone(),
            previous: self.previous.clone(),
            rotation: Some(rotation),
        }
    }

    /// The previous generation, whatever its deadline.
    #[cfg(feature = "pq-hpke")]
    pub(crate) fn previous(&self) -> Option<&PreviousSealKeys> {
        self.previous.as_ref()
    }

    /// The rotating keys, when the deployer attached them.
    #[cfg(feature = "pq-hpke")]
    pub(crate) fn rotation(&self) -> Option<&Arc<SealRotation>> {
        self.rotation.as_ref()
    }

    /// The session `frame` was sealed to, at `now`: the rotating keys first,
    /// newest first, then the seed-derived keys unless the rotation refuses
    /// them, the previous generation last inside its overlap.
    ///
    /// # Errors
    ///
    /// The [`MultihopError`] of [`ExitSession::new`] for the first key tried.
    pub(crate) fn session_for(
        &self,
        frame: &WarrenMultihopFrame,
        exit_id: ExitId,
        now: SystemTime,
    ) -> Result<ExitSession, MultihopError> {
        let mut keys = Vec::with_capacity(4);
        if let Some(rotation) = &self.rotation {
            keys.extend(rotation.classical_at(unix_secs(now)));
        }
        if self.rotation.as_ref().is_none_or(|r| r.opens_seed_keys()) {
            keys.push(self.current.clone());
            if let Some(previous) = self.previous.as_ref().filter(|p| p.live_at(now)) {
                keys.push(previous.classical.clone());
            }
        }
        first_that_opens(
            keys,
            |key| ExitSession::new(key, &frame.encapsulated_key, exit_id),
            |session| session.open(frame).is_ok(),
        )
    }
}

/// The session a `/v2` setup or rekey frame was sealed to, at `now`, in the
/// order of [`ClassicalSealKeys::session_for`].
///
/// # Errors
///
/// The [`MultihopError`] of [`PqExitSession::new`] for the first key tried.
#[cfg(feature = "pq-hpke")]
pub(crate) fn pq_session_for(
    current: &Arc<XWingRecipientSecretKey>,
    previous: Option<&PreviousSealKeys>,
    rotation: Option<&Arc<SealRotation>>,
    frame: &WarrenMultihopFrameV2,
    exit_id: ExitId,
    now: SystemTime,
) -> Result<PqExitSession, MultihopError> {
    let mut keys = Vec::with_capacity(4);
    if let Some(rotation) = rotation {
        keys.extend(rotation.post_quantum_at(unix_secs(now)));
    }
    if rotation.is_none_or(|r| r.opens_seed_keys()) {
        keys.push(current.clone());
        if let Some(older) = previous
            .filter(|p| p.live_at(now))
            .and_then(|p| p.post_quantum.as_ref())
        {
            keys.push(older.clone());
        }
    }
    first_that_opens(
        keys,
        |key| PqExitSession::new(key, &frame.encapsulated_key, &frame.pq_ct, exit_id),
        |session| session.open(frame).is_ok(),
    )
}
