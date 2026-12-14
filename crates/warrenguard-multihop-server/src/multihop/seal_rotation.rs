//! Seal keys an exit draws at random and erases at a deadline (docs/92).
//!
//! The seed-derived keys of [`super::seal_keys`] give no forward secrecy
//! against the node seed: whoever later holds the seed opens every recorded
//! frame. A rotating set is drawn from the operating system's random source,
//! lives in memory and in a file the deployer keeps on a RAM overlay, and is
//! erased once its window and the clock skew allowance have passed. The node
//! key certifies each set with a [`SealRotationStatement`]; a client that
//! verifies it seals to the set in place of the directory's keys.
//!
//! One 32-byte secret names a set: the classical key is derived from it, and
//! the hybrid key carries that classical key as its X25519 half, as the
//! seed-derived pair does.

use std::sync::{Arc, RwLock};

use hkdf::Hkdf;
use rand_core::{OsRng, TryRngCore};
use sha2::Sha256;
use thiserror::Error;
#[cfg(feature = "pq-hpke")]
use warrenguard_multihop::XWingRecipientSecretKey;
use warrenguard_multihop::directory_chain_v3::TypedKey;
use warrenguard_multihop::seal_rotation::{
    SEAL_ROTATION_CLOCK_SKEW_SECS, SEAL_ROTATION_MAX_WINDOW_SECS, SEAL_ROTATION_PERIOD_SECS,
    SealRotationStatement,
};
use warrenguard_multihop::{KemSuite, WarrenKemPrivateKey};
use zeroize::Zeroizing;

use super::{derive_x25519_keypair, pubkey_to_bytes};

/// Length of the secret a rotating set is derived from.
pub const SEAL_ROTATION_SECRET_LEN: usize = 32;

const CLASSICAL_INFO: &[u8] = b"warren/exit/seal-rotation/x25519/v1";
#[cfg(feature = "pq-hpke")]
const POST_QUANTUM_INFO: &[u8] = b"warren/exit/seal-rotation/mlkem768/v1";

/// Version byte of the ring file.
const FILE_VERSION: u8 = 1;
/// One set in the ring file: secret, then the two bounds as u64 big-endian.
const FILE_SET_LEN: usize = SEAL_ROTATION_SECRET_LEN + 16;

/// Why the ring file could not be read.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum SealRotationFileError {
    /// The file is not a ring this build writes.
    #[error("malformed seal rotation file")]
    Malformed,
}

/// The key material each seal key is derived from has the secret's length,
/// the length [`derive_x25519_keypair`] requires at least.
fn expand(
    secret: &[u8; SEAL_ROTATION_SECRET_LEN],
    info: &[u8],
) -> Zeroizing<[u8; SEAL_ROTATION_SECRET_LEN]> {
    let mut out = Zeroizing::new([0u8; SEAL_ROTATION_SECRET_LEN]);
    Hkdf::<Sha256>::new(None, secret)
        .expand(info, out.as_mut())
        .expect("HKDF-Expand 32 bytes always succeeds with sha256");
    out
}

/// One drawn set of seal keys and its window.
pub struct RotatingSealSet {
    secret: Zeroizing<[u8; SEAL_ROTATION_SECRET_LEN]>,
    not_before: u64,
    not_after: u64,
    classical: Arc<WarrenKemPrivateKey>,
    #[cfg(feature = "pq-hpke")]
    post_quantum: Arc<XWingRecipientSecretKey>,
    public: Vec<TypedKey>,
}

impl RotatingSealSet {
    /// The set `secret` names, for the window `[not_before, not_after)`.
    #[must_use]
    pub fn from_secret(
        secret: [u8; SEAL_ROTATION_SECRET_LEN],
        not_before: u64,
        not_after: u64,
    ) -> Self {
        let secret = Zeroizing::new(secret);
        let ikm = expand(&secret, CLASSICAL_INFO);
        let (classical, classical_public) =
            derive_x25519_keypair(ikm.as_ref()).expect("the derived IKM is 32 bytes");
        let classical_public = pubkey_to_bytes(&classical_public).to_vec();
        #[cfg(feature = "pq-hpke")]
        let (post_quantum, hybrid_public) = {
            let mlkem_ikm = expand(&secret, POST_QUANTUM_INFO);
            let (secret_key, public) =
                warrenguard_multihop::derive_exit_xwing_recipient(&classical, mlkem_ikm.as_ref());
            let mut hybrid = public.mlkem768_ek_bytes();
            hybrid.extend_from_slice(&classical_public);
            (secret_key, hybrid)
        };
        let classical_key = TypedKey {
            id: KemSuite::FROZEN_CLASSICAL.id(),
            public_key: classical_public,
        };
        #[cfg(feature = "pq-hpke")]
        let public = vec![
            TypedKey {
                id: KemSuite::FROZEN_HYBRID.id(),
                public_key: hybrid_public,
            },
            classical_key,
        ];
        #[cfg(not(feature = "pq-hpke"))]
        let public = vec![classical_key];
        Self {
            secret,
            not_before,
            not_after,
            classical: Arc::new(classical),
            #[cfg(feature = "pq-hpke")]
            post_quantum: Arc::new(post_quantum),
            public,
        }
    }

    /// A set drawn from the operating system's random source, valid from
    /// `now` for the widest window a client accepts.
    ///
    /// # Panics
    ///
    /// When the operating system's random source fails, which leaves no safe
    /// way to draw a key.
    #[must_use]
    pub fn draw(now: u64) -> Self {
        let mut secret = Zeroizing::new([0u8; SEAL_ROTATION_SECRET_LEN]);
        OsRng
            .try_fill_bytes(secret.as_mut())
            .expect("the operating system's random source");
        Self::from_secret(*secret, now, now + SEAL_ROTATION_MAX_WINDOW_SECS)
    }

    /// Start of the window, unix seconds.
    #[must_use]
    pub fn not_before(&self) -> u64 {
        self.not_before
    }

    /// End of the window, unix seconds.
    #[must_use]
    pub fn not_after(&self) -> u64 {
        self.not_after
    }

    /// The public keys, strongest first.
    #[must_use]
    pub fn public_keys(&self) -> &[TypedKey] {
        &self.public
    }

    /// What the node key certifies for this set.
    #[must_use]
    pub fn statement(&self, node_id: [u8; 16]) -> SealRotationStatement {
        SealRotationStatement {
            node_id,
            seal_keys: self.public.clone(),
            not_before: self.not_before,
            not_after: self.not_after,
        }
    }

    /// The exit still opens frames sealed to this set at `now`: until the end
    /// of the window plus the skew a client allows itself.
    fn opens_at(&self, now: u64) -> bool {
        now < self.not_after.saturating_add(SEAL_ROTATION_CLOCK_SKEW_SECS)
    }
}

impl core::fmt::Debug for RotatingSealSet {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RotatingSealSet")
            .field("not_before", &self.not_before)
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

struct Ring {
    current: Arc<RotatingSealSet>,
    previous: Option<Arc<RotatingSealSet>>,
}

/// The exit's rotating seal keys: the set it certifies now and the one before
/// it, until that one's deadline.
pub struct SealRotation {
    ring: RwLock<Ring>,
    rotation_only: bool,
}

impl core::fmt::Debug for SealRotation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SealRotation")
            .field("rotation_only", &self.rotation_only)
            .finish_non_exhaustive()
    }
}

impl SealRotation {
    /// A ring holding `current`, and `previous` while it still opens.
    #[must_use]
    pub fn new(current: RotatingSealSet, previous: Option<RotatingSealSet>) -> Self {
        Self {
            ring: RwLock::new(Ring {
                current: Arc::new(current),
                previous: previous.map(Arc::new),
            }),
            rotation_only: false,
        }
    }

    /// Refuse every frame sealed to the seed-derived keys: once every client
    /// in service seals to the rotating ones, the node seed opens nothing
    /// that crosses the node.
    #[must_use]
    pub fn rotation_only(mut self) -> Self {
        self.rotation_only = true;
        self
    }

    pub(crate) fn opens_seed_keys(&self) -> bool {
        !self.rotation_only
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Ring> {
        self.ring
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The set the exit certifies now.
    #[must_use]
    pub fn current(&self) -> Arc<RotatingSealSet> {
        self.read().current.clone()
    }

    /// Draw a new set when the current one is a period old, and erase a
    /// previous set past its deadline. Returns `true` when a new set was
    /// drawn: the deployer then persists the ring and publishes the new
    /// statement.
    pub fn rotate_if_due(&self, now: u64) -> bool {
        self.rotate_with(now, RotatingSealSet::draw)
    }

    fn rotate_with(&self, now: u64, draw: impl FnOnce(u64) -> RotatingSealSet) -> bool {
        let mut ring = self
            .ring
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if ring.previous.as_ref().is_some_and(|p| !p.opens_at(now)) {
            ring.previous = None;
        }
        if now
            < ring
                .current
                .not_before
                .saturating_add(SEAL_ROTATION_PERIOD_SECS)
        {
            return false;
        }
        let fresh = Arc::new(draw(now));
        let old = core::mem::replace(&mut ring.current, fresh);
        ring.previous = old.opens_at(now).then_some(old);
        true
    }

    /// The classical keys to try for a frame at `now`, newest first.
    pub(crate) fn classical_at(&self, now: u64) -> Vec<Arc<WarrenKemPrivateKey>> {
        self.sets_at(now)
            .into_iter()
            .map(|set| set.classical.clone())
            .collect()
    }

    /// The post-quantum keys to try for a frame at `now`, newest first.
    #[cfg(feature = "pq-hpke")]
    pub(crate) fn post_quantum_at(&self, now: u64) -> Vec<Arc<XWingRecipientSecretKey>> {
        self.sets_at(now)
            .into_iter()
            .map(|set| set.post_quantum.clone())
            .collect()
    }

    fn sets_at(&self, now: u64) -> Vec<Arc<RotatingSealSet>> {
        let ring = self.read();
        let mut out = Vec::with_capacity(2);
        if ring.current.opens_at(now) {
            out.push(ring.current.clone());
        }
        if let Some(previous) = ring.previous.as_ref().filter(|p| p.opens_at(now)) {
            out.push(previous.clone());
        }
        out
    }

    /// The ring as the deployer keeps it on its RAM overlay: a version byte,
    /// then each set's secret and bounds, current first. It holds secrets:
    /// write it readable by the exit's account alone.
    #[must_use]
    pub fn to_file_bytes(&self) -> Zeroizing<Vec<u8>> {
        let ring = self.read();
        let mut out = Zeroizing::new(Vec::with_capacity(1 + 2 * FILE_SET_LEN));
        out.push(FILE_VERSION);
        for set in core::iter::once(&ring.current).chain(ring.previous.iter()) {
            out.extend_from_slice(set.secret.as_ref());
            out.extend_from_slice(&set.not_before.to_be_bytes());
            out.extend_from_slice(&set.not_after.to_be_bytes());
        }
        out
    }

    /// The ring a file holds, with every set past its deadline at `now`
    /// dropped. `None` when no set of the file still opens.
    ///
    /// # Errors
    ///
    /// [`SealRotationFileError::Malformed`] for bytes this build did not
    /// write.
    pub fn from_file_bytes(bytes: &[u8], now: u64) -> Result<Option<Self>, SealRotationFileError> {
        let Some((&FILE_VERSION, body)) = bytes.split_first() else {
            return Err(SealRotationFileError::Malformed);
        };
        if body.is_empty() || body.len() % FILE_SET_LEN != 0 || body.len() > 2 * FILE_SET_LEN {
            return Err(SealRotationFileError::Malformed);
        }
        let mut sets = body.chunks_exact(FILE_SET_LEN).map(|chunk| {
            let mut secret = [0u8; SEAL_ROTATION_SECRET_LEN];
            secret.copy_from_slice(&chunk[..SEAL_ROTATION_SECRET_LEN]);
            let bound = |at: usize| {
                let mut b = [0u8; 8];
                b.copy_from_slice(&chunk[at..at + 8]);
                u64::from_be_bytes(b)
            };
            let set = RotatingSealSet::from_secret(
                secret,
                bound(SEAL_ROTATION_SECRET_LEN),
                bound(SEAL_ROTATION_SECRET_LEN + 8),
            );
            zeroize::Zeroize::zeroize(&mut secret);
            set
        });
        let current = sets.next().filter(|s| s.opens_at(now));
        let previous = sets.next().filter(|s| s.opens_at(now));
        Ok(match (current, previous) {
            (Some(current), previous) => Some(Self::new(current, previous)),
            (None, Some(previous)) => Some(Self::new(previous, None)),
            (None, None) => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000;

    fn set(byte: u8, not_before: u64) -> RotatingSealSet {
        RotatingSealSet::from_secret(
            [byte; 32],
            not_before,
            not_before + SEAL_ROTATION_MAX_WINDOW_SECS,
        )
    }

    fn public_of(ring: &SealRotation) -> Vec<TypedKey> {
        ring.current().public_keys().to_vec()
    }

    #[test]
    fn a_set_is_a_function_of_its_secret_and_two_secrets_name_two_sets() {
        assert_eq!(set(1, NOW).public_keys(), set(1, NOW).public_keys());
        assert_ne!(set(1, NOW).public_keys(), set(2, NOW).public_keys());
        let drawn = (RotatingSealSet::draw(NOW), RotatingSealSet::draw(NOW));
        assert_ne!(drawn.0.public_keys(), drawn.1.public_keys());
        assert_eq!(
            drawn.0.not_after() - drawn.0.not_before(),
            SEAL_ROTATION_MAX_WINDOW_SECS
        );
    }

    #[cfg(feature = "pq-hpke")]
    #[test]
    fn the_hybrid_key_carries_the_classical_key_as_its_x25519_half() {
        let keys = set(3, NOW).public_keys().to_vec();
        assert_eq!(keys[0].id, KemSuite::FROZEN_HYBRID.id());
        assert_eq!(keys[1].id, KemSuite::FROZEN_CLASSICAL.id());
        assert!(keys[0].public_key.ends_with(&keys[1].public_key));
        assert_eq!(
            keys[0].public_key.len(),
            KemSuite::FROZEN_HYBRID.public_key_len()
        );
    }

    #[test]
    fn the_statement_names_the_node_the_keys_and_the_window() {
        let s = set(4, NOW);
        let statement = s.statement([9; 16]);
        assert_eq!(statement.node_id, [9; 16]);
        assert_eq!(statement.seal_keys, s.public_keys());
        assert_eq!(
            (statement.not_before, statement.not_after),
            (NOW, NOW + SEAL_ROTATION_MAX_WINDOW_SECS)
        );
    }

    #[test]
    fn a_new_set_is_drawn_after_a_period_and_the_old_one_is_kept_until_its_deadline() {
        let ring = SealRotation::new(set(1, NOW), None);
        let first = public_of(&ring);

        assert!(!ring.rotate_with(NOW + SEAL_ROTATION_PERIOD_SECS - 1, |n| set(2, n)));
        assert_eq!(public_of(&ring), first);
        assert!(ring.rotate_with(NOW + SEAL_ROTATION_PERIOD_SECS, |n| set(2, n)));
        assert_ne!(public_of(&ring), first);
        assert_eq!(ring.classical_at(NOW + SEAL_ROTATION_PERIOD_SECS).len(), 2);

        let deadline = NOW + SEAL_ROTATION_MAX_WINDOW_SECS + SEAL_ROTATION_CLOCK_SKEW_SECS;
        assert_eq!(
            ring.classical_at(deadline - 1).len(),
            2,
            "the old set opens until its deadline"
        );
        assert_eq!(ring.classical_at(deadline).len(), 1, "and nothing after it");
    }

    #[test]
    fn a_set_past_its_deadline_is_erased_from_the_ring() {
        let ring = SealRotation::new(set(1, NOW), Some(set(2, NOW - SEAL_ROTATION_PERIOD_SECS)));
        let deadline = NOW + SEAL_ROTATION_PERIOD_SECS + SEAL_ROTATION_CLOCK_SKEW_SECS;

        ring.rotate_with(deadline, |n| set(3, n));

        let reread = SealRotation::from_file_bytes(&ring.to_file_bytes(), deadline)
            .expect("well formed")
            .expect("a set still opens");
        assert_eq!(reread.classical_at(deadline).len(), 2);
        assert!(
            !ring.to_file_bytes().windows(32).any(|w| w == [2; 32]),
            "the erased secret is gone from what the deployer persists"
        );
    }

    #[test]
    fn the_file_round_trips_and_drops_what_no_longer_opens() {
        let ring = SealRotation::new(set(1, NOW), Some(set(2, NOW - SEAL_ROTATION_PERIOD_SECS)));
        let bytes = ring.to_file_bytes();

        let same = SealRotation::from_file_bytes(&bytes, NOW).unwrap().unwrap();
        assert_eq!(public_of(&same), public_of(&ring));
        assert_eq!(same.classical_at(NOW).len(), 2);

        let later = NOW + SEAL_ROTATION_PERIOD_SECS + SEAL_ROTATION_CLOCK_SKEW_SECS;
        let fewer = SealRotation::from_file_bytes(&bytes, later)
            .unwrap()
            .unwrap();
        assert_eq!(fewer.classical_at(later).len(), 1);

        let gone = NOW + SEAL_ROTATION_MAX_WINDOW_SECS + SEAL_ROTATION_CLOCK_SKEW_SECS;
        assert!(
            SealRotation::from_file_bytes(&bytes, gone)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_file_this_build_did_not_write_is_refused() {
        let bytes = SealRotation::new(set(1, NOW), None).to_file_bytes();
        let mut other_version = bytes.to_vec();
        other_version[0] = 2;
        for bad in [
            &b""[..],
            &other_version,
            &bytes[..bytes.len() - 1],
            &[FILE_VERSION][..],
        ] {
            assert_eq!(
                SealRotation::from_file_bytes(bad, NOW).err(),
                Some(SealRotationFileError::Malformed)
            );
        }
    }
}
