//! Plan decision D7: the ML-DSA and SLH-DSA backend in service (RustCrypto
//! `ml-dsa` and `slh-dsa`) is run beside a second, independent one (`fips204`
//! and `fips205`). Both must derive the same keys from the same seeds,
//! produce the same signature from the same randomness, and return the same
//! verdict on every signature of a corpus of known answers and mutations.

mod common;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{load, text};
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use warrenguard_suite::signature::backend::{
    ML_DSA, MlDsaBackend, MlDsaVariant, SLH_DSA, SlhDsaBackend, SlhDsaVariant,
};

/// The reference backend, one call per FIPS 204 operation.
fn fips204_public_key(variant: MlDsaVariant, seed: &[u8; 32]) -> Vec<u8> {
    match variant {
        MlDsaVariant::MlDsa65 => fips204::ml_dsa_65::KG::keygen_from_seed(seed)
            .0
            .into_bytes()
            .to_vec(),
        MlDsaVariant::MlDsa87 => fips204::ml_dsa_87::KG::keygen_from_seed(seed)
            .0
            .into_bytes()
            .to_vec(),
        _ => unreachable!("two variants"),
    }
}

fn fips204_sign(
    variant: MlDsaVariant,
    seed: &[u8; 32],
    message: &[u8],
    ctx: &[u8],
    rnd: &[u8; 32],
) -> Vec<u8> {
    match variant {
        MlDsaVariant::MlDsa65 => fips204::ml_dsa_65::KG::keygen_from_seed(seed)
            .1
            .try_sign_with_seed(rnd, message, ctx)
            .expect("a signature")
            .to_vec(),
        MlDsaVariant::MlDsa87 => fips204::ml_dsa_87::KG::keygen_from_seed(seed)
            .1
            .try_sign_with_seed(rnd, message, ctx)
            .expect("a signature")
            .to_vec(),
        _ => unreachable!("two variants"),
    }
}

fn fips204_verify(
    variant: MlDsaVariant,
    pk: &[u8],
    message: &[u8],
    ctx: &[u8],
    sig: &[u8],
) -> bool {
    match variant {
        MlDsaVariant::MlDsa65 => {
            let (Ok(pk), Ok(sig)) = (
                pk.try_into(),
                <[u8; fips204::ml_dsa_65::SIG_LEN]>::try_from(sig),
            ) else {
                return false;
            };
            fips204::ml_dsa_65::PublicKey::try_from_bytes(pk)
                .is_ok_and(|pk| pk.verify(message, &sig, ctx))
        }
        MlDsaVariant::MlDsa87 => {
            let (Ok(pk), Ok(sig)) = (
                pk.try_into(),
                <[u8; fips204::ml_dsa_87::SIG_LEN]>::try_from(sig),
            ) else {
                return false;
            };
            fips204::ml_dsa_87::PublicKey::try_from_bytes(pk)
                .is_ok_and(|pk| pk.verify(message, &sig, ctx))
        }
        _ => unreachable!("two variants"),
    }
}

/// Signatures each with one byte changed, at the start, the middle, the end
/// (the hint section), plus one byte short and one byte long.
fn mutations(sig: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for at in [
        0,
        1,
        sig.len() / 2,
        sig.len() - 90,
        sig.len() - 2,
        sig.len() - 1,
    ] {
        let mut changed = sig.to_vec();
        changed[at] ^= 0x01;
        out.push(changed);
    }
    out.push(sig[..sig.len() - 1].to_vec());
    let mut long = sig.to_vec();
    long.push(0);
    out.push(long);
    out
}

#[test]
fn both_mldsa_backends_agree_on_the_kat_and_negative_corpus() {
    let file = load("rfc10073_composite_v1.json");
    let m = STANDARD.decode(text(&file["m"])).expect("base64");
    let ctx = STANDARD.decode(text(&file["ctx"])).expect("base64");
    let mut checked = 0;
    for case in file["tests"].as_array().expect("tests") {
        let variant = match text(&case["tcId"]) {
            "id-ML-DSA-65" => MlDsaVariant::MlDsa65,
            "id-ML-DSA-87" => MlDsaVariant::MlDsa87,
            _ => continue,
        };
        let pk = STANDARD.decode(text(&case["pk"])).expect("base64");
        let sk: [u8; 32] = STANDARD
            .decode(text(&case["sk"]))
            .expect("base64")
            .try_into()
            .expect("a seed");
        assert_eq!(fips204_public_key(variant, &sk), pk);
        assert_eq!(ML_DSA.public_key(variant, &sk), pk);
        let mut corpus = Vec::new();
        for (signature, its_ctx) in [("s", &[][..]), ("sWithContext", &ctx[..])] {
            let sig = STANDARD.decode(text(&case[signature])).expect("base64");
            corpus.push((m.clone(), its_ctx.to_vec(), sig.clone(), true));
            corpus.push((m.clone(), b"another context".to_vec(), sig.clone(), false));
            let mut other = m.clone();
            other[0] ^= 0x20;
            corpus.push((other, its_ctx.to_vec(), sig.clone(), false));
            for bad in mutations(&sig) {
                corpus.push((m.clone(), its_ctx.to_vec(), bad, false));
            }
        }
        // Signatures made here, with the same randomness on both sides.
        for (i, message) in [&b""[..], b"warren", &[0xa5; 1000][..]]
            .into_iter()
            .enumerate()
        {
            let rnd = [u8::try_from(i).expect("small"); 32];
            let ours = ML_DSA
                .sign(variant, &sk, message, &ctx, &rnd)
                .expect("a signature");
            let theirs = fips204_sign(variant, &sk, message, &ctx, &rnd);
            assert_eq!(ours, theirs, "{variant:?} signature {i}");
            corpus.push((message.to_vec(), ctx.clone(), ours.clone(), true));
            for bad in mutations(&ours) {
                corpus.push((message.to_vec(), ctx.clone(), bad, false));
            }
        }
        for (message, its_ctx, sig, expected) in &corpus {
            let ours = ML_DSA.verify(variant, &pk, message, its_ctx, sig);
            let theirs = fips204_verify(variant, &pk, message, its_ctx, sig);
            assert_eq!(ours, theirs, "{variant:?}: the backends disagree");
            assert_eq!(ours, *expected, "{variant:?}");
            checked += 1;
        }
    }
    assert!(checked > 60, "{checked}");
}

/// A random-byte source that hands out one fixed `n`-byte string: the
/// `addrnd` of FIPS 205 Algorithm 22.
struct Fixed(Vec<u8>);

impl fips205::RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        unreachable!("only fill_bytes")
    }
    fn next_u64(&mut self) -> u64 {
        unreachable!("only fill_bytes")
    }
    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.0);
    }
    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), fips205::RngError> {
        out.copy_from_slice(&self.0);
        Ok(())
    }
}

impl fips205::CryptoRng for Fixed {}

macro_rules! fips205_check {
    ($module:ident, $variant:expr, $n:literal) => {{
        use fips205::$module as slh;
        let variant = $variant;
        let seeds: Vec<u8> = (0..3 * $n)
            .map(|i| u8::try_from(i * 7 % 251).expect("byte"))
            .collect();
        let part =
            |i: usize| -> [u8; $n] { seeds[i * $n..(i + 1) * $n].try_into().expect("n bytes") };
        let (pk, sk) = slh::KG::keygen_from_seed(&part(0), &part(1), &part(2));
        let pk_bytes = pk.clone().into_bytes().to_vec();
        assert_eq!(
            SLH_DSA.public_key(variant, &seeds),
            Some(pk_bytes.clone()),
            "{variant:?} key"
        );
        let addrnd = vec![0x5a; $n];
        let message = b"warren succession statement";
        let ours = SLH_DSA
            .sign(variant, &seeds, message, &[], &addrnd)
            .expect("a signature");
        let theirs = sk
            .try_sign_with_rng(&mut Fixed(addrnd.clone()), message, &[], true)
            .expect("a signature")
            .to_vec();
        assert_eq!(ours, theirs, "{variant:?} signature");
        let mut corpus = vec![(message.to_vec(), ours.clone(), true)];
        corpus.push((b"another statement".to_vec(), ours.clone(), false));
        for bad in mutations(&ours) {
            corpus.push((message.to_vec(), bad, false));
        }
        for (msg, sig, expected) in &corpus {
            let mine = SLH_DSA.verify(variant, &pk_bytes, msg, &[], sig);
            let other = <[u8; slh::SIG_LEN]>::try_from(sig.as_slice())
                .is_ok_and(|sig| pk.verify(msg, &sig, &[]));
            assert_eq!(mine, other, "{variant:?}: the backends disagree");
            assert_eq!(mine, *expected, "{variant:?}");
        }
    }};
}

#[test]
fn both_slhdsa_backends_agree_on_keys_signatures_and_verdicts() {
    fips205_check!(slh_dsa_sha2_192s, SlhDsaVariant::Sha2_192s, 24);
    fips205_check!(slh_dsa_sha2_256s, SlhDsaVariant::Sha2_256s, 32);
}
