//! The `/v1` seal, [`KemSuite::Dhkem`](crate::KemSuite::Dhkem): HPKE base
//! mode (RFC 9180) with DHKEM(X25519, HKDF-SHA256) (0x0020), HKDF-SHA256
//! (0x0001) and ChaCha20-Poly1305 (0x0003).
//!
//! The key types are the backend's own under role-named aliases, so a
//! consumer that holds one keeps it; every operation on them is a function
//! of this module.

use hpke::aead::{AeadCtxR, AeadCtxS};
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use rand_core::{CryptoRng, RngCore};

use super::SealError;

/// The HPKE authenticated cipher of the suite.
pub type SuiteAead = hpke::aead::ChaCha20Poly1305;

/// The HPKE key derivation of the suite.
pub type SuiteKdf = hpke::kdf::HkdfSha256;

/// The HPKE key encapsulation of the suite.
pub type SuiteKem = hpke::kem::X25519HkdfSha256;

/// A recipient's public key.
pub type PublicKey = <SuiteKem as hpke::Kem>::PublicKey;

/// A recipient's private key. Zeroized on drop by its backend; renders no
/// key material.
pub type PrivateKey = <SuiteKem as hpke::Kem>::PrivateKey;

/// The encapsulated key a sender transmits.
pub type EncappedKey = <SuiteKem as hpke::Kem>::EncappedKey;

/// Length of a public key, of an encapsulated key and of a private key.
pub const KEY_LEN: usize = 32;

/// The sender side of a session, held for its exporter: every per-packet key
/// is exported from it under an info naming the packet.
pub struct SenderContext(AeadCtxS<SuiteAead, SuiteKdf, SuiteKem>);

/// The recipient side of a session, held for its exporter.
pub struct ReceiverContext(AeadCtxR<SuiteAead, SuiteKdf, SuiteKem>);

impl SenderContext {
    /// Fills `out` with the key the session exports under `info`.
    ///
    /// # Errors
    ///
    /// [`SealError::Export`] for an output longer than the exporter yields.
    pub fn export(&self, info: &[u8], out: &mut [u8]) -> Result<(), SealError> {
        self.0.export(info, out).map_err(|_| SealError::Export)
    }
}

impl ReceiverContext {
    /// Fills `out` with the key the session exports under `info`.
    ///
    /// # Errors
    ///
    /// [`SealError::Export`] for an output longer than the exporter yields.
    pub fn export(&self, info: &[u8], out: &mut [u8]) -> Result<(), SealError> {
        self.0.export(info, out).map_err(|_| SealError::Export)
    }
}

/// Opens a session to `recipient` under `info`: the encapsulated key to send,
/// and the sender context.
///
/// # Errors
///
/// [`SealError::Setup`] if the encapsulation fails (a recipient key of small
/// order).
pub fn setup_sender<R: CryptoRng + RngCore>(
    recipient: &PublicKey,
    info: &[u8],
    rng: &mut R,
) -> Result<([u8; KEY_LEN], SenderContext), SealError> {
    let (encapped, ctx) = hpke::setup_sender::<SuiteAead, SuiteKdf, SuiteKem, R>(
        &OpModeS::Base,
        recipient,
        info,
        rng,
    )
    .map_err(|_| SealError::Setup)?;
    Ok((encapped.to_bytes().into(), SenderContext(ctx)))
}

/// Accepts the session a sender opened with `encapsulated_key` under `info`.
///
/// # Errors
///
/// [`SealError::InvalidKey`] if the encapsulated key does not decode,
/// [`SealError::Setup`] if the decapsulation fails.
pub fn setup_receiver(
    private_key: &PrivateKey,
    encapsulated_key: &[u8; KEY_LEN],
    info: &[u8],
) -> Result<ReceiverContext, SealError> {
    let encapped = EncappedKey::from_bytes(encapsulated_key).map_err(|_| SealError::InvalidKey)?;
    hpke::setup_receiver::<SuiteAead, SuiteKdf, SuiteKem>(
        &OpModeR::Base,
        private_key,
        &encapped,
        info,
    )
    .map(ReceiverContext)
    .map_err(|_| SealError::Setup)
}

/// Seals one message to `recipient` (HPKE single-shot): the encapsulated key
/// and the ciphertext with its tag.
///
/// # Errors
///
/// [`SealError::Seal`] if the encapsulation or the encryption fails.
pub fn seal_once<R: CryptoRng + RngCore>(
    recipient: &PublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut R,
) -> Result<([u8; KEY_LEN], Vec<u8>), SealError> {
    let (encapped, ciphertext) = hpke::single_shot_seal::<SuiteAead, SuiteKdf, SuiteKem, R>(
        &OpModeS::Base,
        recipient,
        info,
        plaintext,
        aad,
        rng,
    )
    .map_err(|_| SealError::Seal)?;
    Ok((encapped.to_bytes().into(), ciphertext))
}

/// Opens one message sealed by [`seal_once`].
///
/// # Errors
///
/// [`SealError::Open`] for an encapsulated key that does not decode or a
/// ciphertext that does not authenticate.
pub fn open_once(
    private_key: &PrivateKey,
    encapsulated_key: &[u8; KEY_LEN],
    info: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, SealError> {
    let encapped = EncappedKey::from_bytes(encapsulated_key).map_err(|_| SealError::Open)?;
    hpke::single_shot_open::<SuiteAead, SuiteKdf, SuiteKem>(
        &OpModeR::Base,
        private_key,
        &encapped,
        info,
        ciphertext,
        aad,
    )
    .map_err(|_| SealError::Open)
}

/// The key pair derived from input keying material (RFC 9180 `DeriveKeyPair`).
#[must_use]
pub fn derive_key_pair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
    SuiteKem::derive_keypair(ikm)
}

/// The public key of `private_key`.
#[must_use]
pub fn public_key_of(private_key: &PrivateKey) -> PublicKey {
    SuiteKem::sk_to_pk(private_key)
}

/// Decodes a public key.
///
/// # Errors
///
/// [`SealError::InvalidKey`] for an encoding the backend refuses.
pub fn public_key_from_bytes(bytes: &[u8; KEY_LEN]) -> Result<PublicKey, SealError> {
    PublicKey::from_bytes(bytes).map_err(|_| SealError::InvalidKey)
}

/// The encoding of a public key.
#[must_use]
pub fn public_key_bytes(public_key: &PublicKey) -> [u8; KEY_LEN] {
    public_key.to_bytes().into()
}

/// Decodes a private key.
///
/// # Errors
///
/// [`SealError::InvalidKey`] for an encoding the backend refuses.
pub fn private_key_from_bytes(bytes: &[u8; KEY_LEN]) -> Result<PrivateKey, SealError> {
    PrivateKey::from_bytes(bytes).map_err(|_| SealError::InvalidKey)
}

/// The encoding of a private key, in a buffer zeroized on drop.
#[must_use]
pub fn private_key_bytes(private_key: &PrivateKey) -> zeroize::Zeroizing<[u8; KEY_LEN]> {
    zeroize::Zeroizing::new(private_key.to_bytes().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Counter(u8);

    impl RngCore for Counter {
        fn next_u32(&mut self) -> u32 {
            u32::from(self.next_byte())
        }
        fn next_u64(&mut self) -> u64 {
            u64::from(self.next_byte())
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for byte in dest {
                *byte = self.next_byte();
            }
        }
    }

    impl CryptoRng for Counter {}

    impl Counter {
        fn next_byte(&mut self) -> u8 {
            self.0 = self.0.wrapping_add(1);
            self.0
        }
    }

    #[test]
    fn both_ends_of_a_session_export_the_same_key() {
        let (sk, pk) = derive_key_pair(b"suite classical seal test ikm");
        let (encapped, sender) = setup_sender(&pk, b"info", &mut Counter(0)).expect("setup");
        let receiver = setup_receiver(&sk, &encapped, b"info").expect("accept");
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        sender.export(b"packet", &mut a).expect("export");
        receiver.export(b"packet", &mut b).expect("export");
        assert_eq!(a, b);
        receiver.export(b"other", &mut b).expect("export");
        assert_ne!(a, b);
    }

    #[test]
    fn a_small_order_recipient_and_an_oversize_export_are_refused() {
        let zero = public_key_from_bytes(&[0u8; KEY_LEN]).expect("decodes as bytes");
        assert_eq!(
            setup_sender(&zero, b"info", &mut Counter(0)).err(),
            Some(SealError::Setup),
            "a recipient of small order yields no shared secret"
        );
        let (_, pk) = derive_key_pair(b"suite classical seal test ikm");
        let (_, sender) = setup_sender(&pk, b"info", &mut Counter(0)).expect("setup");
        let mut too_long = vec![0u8; 255 * 32 + 1];
        assert_eq!(
            sender.export(b"packet", &mut too_long),
            Err(SealError::Export)
        );
    }

    #[test]
    fn a_session_under_another_info_exports_another_key() {
        let (sk, pk) = derive_key_pair(b"suite classical seal test ikm");
        let (encapped, sender) = setup_sender(&pk, b"info", &mut Counter(0)).expect("setup");
        let receiver = setup_receiver(&sk, &encapped, b"other info").expect("accept");
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        sender.export(b"packet", &mut a).expect("export");
        receiver.export(b"packet", &mut b).expect("export");
        assert_ne!(a, b);
    }

    #[test]
    fn a_message_sealed_once_opens_once_under_the_same_aad_only() {
        let (sk, pk) = derive_key_pair(b"suite classical seal test ikm");
        let (encapped, ct) =
            seal_once(&pk, b"info", b"aad", b"secret", &mut Counter(9)).expect("seal");
        assert_eq!(
            open_once(&sk, &encapped, b"info", b"aad", &ct).expect("open"),
            b"secret"
        );
        assert_eq!(
            open_once(&sk, &encapped, b"info", b"aaz", &ct).err(),
            Some(SealError::Open)
        );
    }

    #[test]
    fn keys_round_trip_through_their_encodings() {
        let (sk, pk) = derive_key_pair(b"suite classical seal test ikm");
        let pk_bytes = public_key_bytes(&pk);
        assert_eq!(
            public_key_bytes(&public_key_from_bytes(&pk_bytes).expect("decode")),
            pk_bytes
        );
        let sk_again = private_key_from_bytes(&private_key_bytes(&sk)).expect("decode");
        assert_eq!(public_key_bytes(&public_key_of(&sk_again)), pk_bytes);
    }
}
