//! The post-quantum signature backends, behind traits (plan decision D7): the
//! suite code calls ML-DSA and SLH-DSA through [`MlDsaBackend`] and
//! [`SlhDsaBackend`] and never names a library, so a backend can be replaced,
//! or a second one compared against the first in a test, without touching a
//! composite or a format.
//!
//! The backend in service is RustCrypto's `ml-dsa` and `slh-dsa`: pure Rust,
//! so every client target (Android, iOS, Windows, musl) builds it with no C
//! toolchain, and both expose what plan rule R4 requires of a backend, key
//! generation from a seed and a context string. The differential test of the
//! crate runs `fips204` and `fips205` beside it.

use ml_dsa::{MlDsa65, MlDsa87, MlDsaParams};
use slh_dsa::{Sha2_192s, Sha2_256s};
use zeroize::Zeroizing;

/// An ML-DSA parameter set (FIPS 204, Table 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MlDsaVariant {
    /// ML-DSA-65.
    MlDsa65,
    /// ML-DSA-87.
    MlDsa87,
}

/// An SLH-DSA parameter set (FIPS 205, Table 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SlhDsaVariant {
    /// SLH-DSA-SHA2-192s.
    Sha2_192s,
    /// SLH-DSA-SHA2-256s.
    Sha2_256s,
}

impl MlDsaVariant {
    /// Public key length (FIPS 204, Table 2).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::MlDsa65 => 1952,
            Self::MlDsa87 => 2592,
        }
    }

    /// Signature length (FIPS 204, Table 2).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::MlDsa65 => 3309,
            Self::MlDsa87 => 4627,
        }
    }
}

impl SlhDsaVariant {
    /// The security parameter `n` in bytes.
    #[must_use]
    pub const fn n(self) -> usize {
        match self {
            Self::Sha2_192s => 24,
            Self::Sha2_256s => 32,
        }
    }

    /// Signature length (FIPS 205, Table 2).
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Sha2_192s => 16224,
            Self::Sha2_256s => 29792,
        }
    }
}

/// ML-DSA (FIPS 204), pure mode with a context string.
pub trait MlDsaBackend {
    /// The public key of `ML-DSA.KeyGen_internal(seed)` (Algorithm 6).
    fn public_key(&self, variant: MlDsaVariant, seed: &[u8; 32]) -> Vec<u8>;

    /// `ML-DSA.Sign` (Algorithm 2) with the key of `seed`, hedged with the 32
    /// bytes `rnd`; `None` when `ctx` exceeds 255 bytes.
    fn sign(
        &self,
        variant: MlDsaVariant,
        seed: &[u8; 32],
        message: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Option<Vec<u8>>;

    /// `ML-DSA.Verify` (Algorithm 3). Any malformed input is `false`.
    fn verify(
        &self,
        variant: MlDsaVariant,
        public_key: &[u8],
        message: &[u8],
        ctx: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// SLH-DSA (FIPS 205), pure mode with a context string.
pub trait SlhDsaBackend {
    /// The public key of `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`
    /// (Algorithm 18), from their concatenation; `None` for another length.
    fn public_key(&self, variant: SlhDsaVariant, seeds: &[u8]) -> Option<Vec<u8>>;

    /// `slh_sign` (Algorithm 22) hedged with `addrnd` (`n` bytes); `None`
    /// for a wrong length or a context above 255 bytes.
    fn sign(
        &self,
        variant: SlhDsaVariant,
        seeds: &[u8],
        message: &[u8],
        ctx: &[u8],
        addrnd: &[u8],
    ) -> Option<Vec<u8>>;

    /// `slh_verify` (Algorithm 24). Any malformed input is `false`.
    fn verify(
        &self,
        variant: SlhDsaVariant,
        public_key: &[u8],
        message: &[u8],
        ctx: &[u8],
        signature: &[u8],
    ) -> bool;
}

/// The ML-DSA backend in service: RustCrypto `ml-dsa`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RustCryptoMlDsa;

/// The SLH-DSA backend in service: RustCrypto `slh-dsa`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RustCryptoSlhDsa;

/// The seed as the crate takes it, wiped when dropped.
fn ml_seed(seed: &[u8; 32]) -> Zeroizing<ml_dsa::Seed> {
    Zeroizing::new(ml_dsa::Seed::from(*seed))
}

fn ml_public_key<P: MlDsaParams>(seed: &[u8; 32]) -> Vec<u8> {
    let key = ml_dsa::ExpandedSigningKey::<P>::from_seed(&ml_seed(seed));
    key.verifying_key().encode().to_vec()
}

fn ml_sign<P: MlDsaParams>(
    seed: &[u8; 32],
    message: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
) -> Option<Vec<u8>> {
    let ctx_len = u8::try_from(ctx.len()).ok()?;
    let key = ml_dsa::ExpandedSigningKey::<P>::from_seed(&ml_seed(seed));
    // FIPS 204 Algorithm 2: M' = 0 || len(ctx) || ctx || M, then
    // Sign_internal hedged with rnd. The crate's rejection loop panics only
    // past 2^16 / l attempts, which no key reaches (FIPS 204 section 3.4).
    let signature = key.sign_internal(&[&[0, ctx_len], ctx, message], &ml_seed(rnd));
    Some(signature.encode().to_vec())
}

fn ml_verify<P: MlDsaParams>(
    public_key: &[u8],
    message: &[u8],
    ctx: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(encoded) = ml_dsa::EncodedVerifyingKey::<P>::try_from(public_key) else {
        return false;
    };
    let Ok(signature) = ml_dsa::Signature::<P>::try_from(signature) else {
        return false;
    };
    ml_dsa::VerifyingKey::<P>::decode(&encoded).verify_with_context(message, ctx, &signature)
}

impl MlDsaBackend for RustCryptoMlDsa {
    fn public_key(&self, variant: MlDsaVariant, seed: &[u8; 32]) -> Vec<u8> {
        match variant {
            MlDsaVariant::MlDsa65 => ml_public_key::<MlDsa65>(seed),
            MlDsaVariant::MlDsa87 => ml_public_key::<MlDsa87>(seed),
        }
    }

    fn sign(
        &self,
        variant: MlDsaVariant,
        seed: &[u8; 32],
        message: &[u8],
        ctx: &[u8],
        rnd: &[u8; 32],
    ) -> Option<Vec<u8>> {
        match variant {
            MlDsaVariant::MlDsa65 => ml_sign::<MlDsa65>(seed, message, ctx, rnd),
            MlDsaVariant::MlDsa87 => ml_sign::<MlDsa87>(seed, message, ctx, rnd),
        }
    }

    fn verify(
        &self,
        variant: MlDsaVariant,
        public_key: &[u8],
        message: &[u8],
        ctx: &[u8],
        signature: &[u8],
    ) -> bool {
        match variant {
            MlDsaVariant::MlDsa65 => ml_verify::<MlDsa65>(public_key, message, ctx, signature),
            MlDsaVariant::MlDsa87 => ml_verify::<MlDsa87>(public_key, message, ctx, signature),
        }
    }
}

fn slh_key<P: slh_dsa::ParameterSet>(seeds: &[u8], n: usize) -> Option<slh_dsa::SigningKey<P>> {
    if seeds.len() != 3 * n {
        return None;
    }
    Some(slh_dsa::SigningKey::<P>::slh_keygen_internal(
        &seeds[..n],
        &seeds[n..2 * n],
        &seeds[2 * n..],
    ))
}

fn slh_public_key<P: slh_dsa::ParameterSet>(seeds: &[u8], n: usize) -> Option<Vec<u8>> {
    let key = slh_key::<P>(seeds, n)?;
    Some(
        AsRef::<slh_dsa::VerifyingKey<P>>::as_ref(&key)
            .to_bytes()
            .to_vec(),
    )
}

fn slh_sign<P: slh_dsa::ParameterSet>(
    seeds: &[u8],
    n: usize,
    message: &[u8],
    ctx: &[u8],
    addrnd: &[u8],
) -> Option<Vec<u8>> {
    if addrnd.len() != n {
        return None;
    }
    let key = slh_key::<P>(seeds, n)?;
    let signature = key.try_sign_with_context(message, ctx, Some(addrnd)).ok()?;
    Some(signature.to_bytes().to_vec())
}

fn slh_verify<P: slh_dsa::ParameterSet>(
    public_key: &[u8],
    message: &[u8],
    ctx: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(key) = slh_dsa::VerifyingKey::<P>::try_from(public_key) else {
        return false;
    };
    let Ok(signature) = slh_dsa::Signature::<P>::try_from(signature) else {
        return false;
    };
    key.try_verify_with_context(message, ctx, &signature)
        .is_ok()
}

impl SlhDsaBackend for RustCryptoSlhDsa {
    fn public_key(&self, variant: SlhDsaVariant, seeds: &[u8]) -> Option<Vec<u8>> {
        match variant {
            SlhDsaVariant::Sha2_192s => slh_public_key::<Sha2_192s>(seeds, variant.n()),
            SlhDsaVariant::Sha2_256s => slh_public_key::<Sha2_256s>(seeds, variant.n()),
        }
    }

    fn sign(
        &self,
        variant: SlhDsaVariant,
        seeds: &[u8],
        message: &[u8],
        ctx: &[u8],
        addrnd: &[u8],
    ) -> Option<Vec<u8>> {
        match variant {
            SlhDsaVariant::Sha2_192s => {
                slh_sign::<Sha2_192s>(seeds, variant.n(), message, ctx, addrnd)
            }
            SlhDsaVariant::Sha2_256s => {
                slh_sign::<Sha2_256s>(seeds, variant.n(), message, ctx, addrnd)
            }
        }
    }

    fn verify(
        &self,
        variant: SlhDsaVariant,
        public_key: &[u8],
        message: &[u8],
        ctx: &[u8],
        signature: &[u8],
    ) -> bool {
        match variant {
            SlhDsaVariant::Sha2_192s => {
                slh_verify::<Sha2_192s>(public_key, message, ctx, signature)
            }
            SlhDsaVariant::Sha2_256s => {
                slh_verify::<Sha2_256s>(public_key, message, ctx, signature)
            }
        }
    }
}

/// The ML-DSA backend the suite signs and verifies with.
pub const ML_DSA: RustCryptoMlDsa = RustCryptoMlDsa;

/// The SLH-DSA backend the suite signs and verifies with.
pub const SLH_DSA: RustCryptoSlhDsa = RustCryptoSlhDsa;
