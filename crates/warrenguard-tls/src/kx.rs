//! Pure-Rust `X25519MLKEM768` TLS 1.3 key exchange (RFC 10024), usable on the
//! ring provider.
//!
//! rustls only ships this hybrid group inside its aws-lc-rs provider, which
//! needs a C toolchain on every target. This module builds the same group from
//! the RustCrypto `ml-kem` crate and `x25519-dalek`, so a ring build (the exit's
//! musl binary, Android, Windows) can accept it with no new native dependency.
//!
//! Wire layout, from RFC 10024 section 4 (the order is reversed relative to the
//! group's name, for historical reasons):
//!
//! - client share: ML-KEM-768 encapsulation key (1184) || X25519 public (32);
//! - server share: ML-KEM-768 ciphertext (1088) || X25519 public (32);
//! - shared secret: ML-KEM shared secret (32) || X25519 shared secret (32).
//!
//! Validation, also from RFC 10024 section 4: the server runs the FIPS 203
//! section 7.2 encapsulation key check on the client's key, both sides refuse a
//! share of the wrong length, and both sides refuse an all-zero X25519 shared
//! secret (RFC 8446 section 7.4.2). Every refusal is
//! [`PeerMisbehaved::InvalidKeyShare`], which rustls turns into an
//! `illegal_parameter` alert, and carries no key material.
//!
//! The buffers this module owns are zeroized when they go out of scope, early
//! returns included: the X25519 scalar, the keygen seeds, the encapsulation
//! randomness and both component shared secrets. The ML-KEM decapsulation key
//! is zeroized by `ml-kem` itself. The combined shared secret is handed to
//! rustls as a [`SharedSecret`], which zeroizes its own buffer on drop. Not
//! covered: the intermediates inside `ml-kem` and `x25519-dalek`, the scalar
//! copy `x25519()` takes by value, and stack copies left by moves.

use kem::Decapsulate;
use ml_kem::kem::{DecapsulationKey, EncapsulationKey};
use ml_kem::{
    B32, Ciphertext, EncapsulateDeterministic, Encoded, EncodedSizeUser, KemCore, MlKem768,
    MlKem768Params,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use x25519_dalek::{X25519_BASEPOINT_BYTES, x25519};
use zeroize::{Zeroize, Zeroizing};

/// The `X25519MLKEM768` hybrid group (IANA 0x11EC), pure Rust.
///
/// Usable on both sides of a TLS 1.3 handshake. On a server it is selected
/// whenever the client lists it before any other group the server supports
/// (rustls 0.23 follows the client's `supported_groups` order); browsers list
/// it first.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &X25519MlKem768;

const X25519_LEN: usize = 32;
const MLKEM768_ENCAP_KEY_LEN: usize = 1184;
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
const CLIENT_SHARE_LEN: usize = MLKEM768_ENCAP_KEY_LEN + X25519_LEN;
const SERVER_SHARE_LEN: usize = MLKEM768_CIPHERTEXT_LEN + X25519_LEN;
const SHARED_SECRET_LEN: usize = 64;

const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

#[derive(Debug)]
struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let d = SecretB32::random()?;
        let z = SecretB32::random()?;
        let (decapsulation_key, encapsulation_key) = MlKem768::generate_deterministic(&d.0, &z.0);

        let x25519_secret = X25519Secret::generate()?;

        let mut pub_key = Vec::with_capacity(CLIENT_SHARE_LEN);
        pub_key.extend_from_slice(&encapsulation_key.as_bytes());
        pub_key.extend_from_slice(&x25519_secret.public());

        Ok(Box::new(ActiveX25519MlKem768 {
            decapsulation_key,
            x25519_secret,
            pub_key,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        if client_share.len() != CLIENT_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (encap_key_bytes, client_x25519) = client_share.split_at(MLKEM768_ENCAP_KEY_LEN);
        let encapsulation_key = checked_encapsulation_key(encap_key_bytes)?;

        let x25519_secret = X25519Secret::generate()?;
        let x25519_shared = x25519_secret.agree(client_x25519)?;

        let m = SecretB32::random()?;
        // Infallible in ml-kem 0.2 (its error type is `()` and never returned);
        // mapped rather than unwrapped so a future fallible version cannot panic
        // the handshake. Not the peer's fault, so not `InvalidKeyShare`.
        let (ciphertext, mlkem_shared) = encapsulation_key
            .encapsulate_deterministic(&m.0)
            .map_err(|()| Error::General("ML-KEM encapsulation failed".into()))?;
        let mlkem_shared = SecretB32(mlkem_shared);

        let mut pub_key = Vec::with_capacity(SERVER_SHARE_LEN);
        pub_key.extend_from_slice(&ciphertext);
        pub_key.extend_from_slice(&x25519_secret.public());

        let secret = concat_secret(&mlkem_shared.0, x25519_shared.as_ref());

        Ok(CompletedKeyExchange {
            group: NamedGroup::X25519MLKEM768,
            pub_key,
            secret,
        })
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// A client's in-flight hybrid exchange. Deliberately not `Debug`: it holds
/// the ML-KEM decapsulation key and the X25519 scalar.
struct ActiveX25519MlKem768 {
    /// Zeroized on drop by `ml-kem` (its `zeroize` feature).
    decapsulation_key: DecapsulationKey<MlKem768Params>,
    x25519_secret: X25519Secret,
    pub_key: Vec<u8>,
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        if peer_pub_key.len() != SERVER_SHARE_LEN {
            return Err(INVALID_KEY_SHARE);
        }
        let (ciphertext, server_x25519) = peer_pub_key.split_at(MLKEM768_CIPHERTEXT_LEN);
        let ciphertext =
            Ciphertext::<MlKem768>::try_from(ciphertext).map_err(|_| INVALID_KEY_SHARE)?;

        let x25519_shared = self.x25519_secret.agree(server_x25519)?;
        // Decapsulation is infallible in ml-kem 0.2: implicit rejection turns a
        // bad ciphertext into a pseudorandom secret, and the handshake then
        // fails at Finished. Mapped rather than unwrapped, as encapsulation is;
        // rustls answers any error from here with `illegal_parameter`.
        let mlkem_shared = SecretB32(
            self.decapsulation_key
                .decapsulate(&ciphertext)
                .map_err(|()| Error::General("ML-KEM decapsulation failed".into()))?,
        );

        Ok(concat_secret(&mlkem_shared.0, x25519_shared.as_ref()))
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.pub_key[MLKEM768_ENCAP_KEY_LEN..]))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        let shared = self.x25519_secret.agree(peer_pub_key)?;
        Ok(SharedSecret::from(&shared[..]))
    }

    fn pub_key(&self) -> &[u8] {
        &self.pub_key
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

/// 32 secret bytes in `ml-kem`'s array type (keygen seeds, encapsulation
/// randomness, the ML-KEM shared secret), zeroized on drop on every path,
/// early returns included. `ml-kem` 0.2 does not zeroize these itself.
struct SecretB32(B32);

impl SecretB32 {
    fn random() -> Result<Self, Error> {
        let mut bytes = Self(B32::default());
        fill_random(bytes.0.as_mut_slice())?;
        Ok(bytes)
    }
}

impl Drop for SecretB32 {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// An ephemeral X25519 scalar, zeroized on drop.
struct X25519Secret(Zeroizing<[u8; X25519_LEN]>);

impl X25519Secret {
    fn generate() -> Result<Self, Error> {
        let mut scalar = Zeroizing::new([0u8; X25519_LEN]);
        fill_random(scalar.as_mut())?;
        Ok(Self(scalar))
    }

    fn public(&self) -> [u8; X25519_LEN] {
        x25519(*self.0, X25519_BASEPOINT_BYTES)
    }

    /// RFC 7748 X25519 with the RFC 8446 section 7.4.2 all-zero check, which
    /// refuses a low-order peer point.
    fn agree(&self, peer: &[u8]) -> Result<Zeroizing<[u8; X25519_LEN]>, Error> {
        let peer: [u8; X25519_LEN] = peer.try_into().map_err(|_| INVALID_KEY_SHARE)?;
        let shared = Zeroizing::new(x25519(*self.0, peer));
        let all_zero = shared.iter().fold(0u8, |acc, b| acc | b) == 0;
        if all_zero {
            return Err(INVALID_KEY_SHARE);
        }
        Ok(shared)
    }
}

/// Parses the client's encapsulation key and runs the FIPS 203 section 7.2
/// modulus check: every 12-bit coefficient must already be reduced mod q, which
/// holds exactly when decoding then re-encoding returns the input bytes.
/// ml-kem 0.2 reduces silently on decode, so the check is done here.
fn checked_encapsulation_key(bytes: &[u8]) -> Result<EncapsulationKey<MlKem768Params>, Error> {
    let encoded = Encoded::<EncapsulationKey<MlKem768Params>>::try_from(bytes)
        .map_err(|_| INVALID_KEY_SHARE)?;
    let key = EncapsulationKey::<MlKem768Params>::from_bytes(&encoded);
    if key.as_bytes() != encoded {
        return Err(INVALID_KEY_SHARE);
    }
    Ok(key)
}

fn concat_secret(mlkem: &[u8], x25519: &[u8]) -> SharedSecret {
    let mut buf = Zeroizing::new(Vec::with_capacity(SHARED_SECRET_LEN));
    buf.extend_from_slice(mlkem);
    buf.extend_from_slice(x25519);
    SharedSecret::from(&buf[..])
}

fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    SystemRandom::new()
        .fill(buf)
        .map_err(|_| Error::FailedToGetRandomBytes)
}
