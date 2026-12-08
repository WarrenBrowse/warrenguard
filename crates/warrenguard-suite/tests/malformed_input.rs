//! Every decoder and verifier of the signature half takes bytes from the
//! network. Fed deterministic pseudo-random bytes of every length that
//! matters, each must refuse them and never panic.

use warrenguard_suite::SigAlg;
use warrenguard_suite::signature::{
    KeyPurpose, PublicKey, SignatureSet, SignedSuccession, SigningKey, SuccessionStatement,
};

/// xorshift64*: reproducible bytes with no dependency.
struct Bytes(u64);

impl Bytes {
    fn fill(&mut self, len: usize) -> Vec<u8> {
        (0..len)
            .map(|_| {
                self.0 ^= self.0 >> 12;
                self.0 ^= self.0 << 25;
                self.0 ^= self.0 >> 27;
                self.0.wrapping_mul(0x2545_f491_4f6c_dd1d).to_be_bytes()[0]
            })
            .collect()
    }
}

#[test]
fn malformed_keys_signatures_and_sets_are_refused_without_a_panic() {
    let mut random = Bytes(0x9e37_79b9_7f4a_7c15);
    for alg in SigAlg::ALL {
        // A key of the right length but random content, and keys of the
        // wrong length.
        for len in [
            0,
            1,
            alg.public_key_len() - 1,
            alg.public_key_len(),
            alg.public_key_len() + 1,
        ] {
            let _ = PublicKey::decode(alg, &random.fill(len));
        }
        // A real key against random signatures of every boundary length.
        let material = random.fill(alg.key_material_len());
        let key = SigningKey::from_key_material(alg, KeyPurpose::Objects, &material)
            .expect("any material of the right length is a key");
        let public = key.public_key();
        let max = alg.max_signature_len();
        for len in [0, 1, 64, 97, 3309, 3310, 4627, 4628, max - 1, max, max + 1] {
            for _ in 0..3 {
                assert!(!public.verify(b"body", &random.fill(len)), "{alg:?} {len}");
            }
        }
        // A real signature with its halves cut at every byte near the seam.
        let signature = key.sign(b"body", &[1; 32]).expect("a signature");
        assert!(public.verify(b"body", &signature));
        for cut in signature.len().saturating_sub(120)..signature.len() {
            assert!(
                !public.verify(b"body", &signature[..cut]),
                "{alg:?} cut at {cut}"
            );
        }
    }
    for len in [0, 1, 2, 9, 10, 11, 64, 4096] {
        for _ in 0..50 {
            let bytes = random.fill(len);
            let _ = SignatureSet::decode(&bytes);
            let _ = SignedSuccession::decode(&bytes);
            let mut statement = b"warren/succession/v1".to_vec();
            statement.extend(&bytes);
            let _ = SuccessionStatement::decode(&statement);
        }
    }
    // A set announcing more entries, or a longer signature, than it holds.
    for bytes in [
        vec![0xff, 0xff, 0xff, 0xff, 0x0f],
        vec![
            0x01, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0x0f,
        ],
        vec![
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
        ],
    ] {
        assert!(SignatureSet::decode(&bytes).is_err());
        assert!(SignedSuccession::decode(&bytes).is_err());
    }
}
