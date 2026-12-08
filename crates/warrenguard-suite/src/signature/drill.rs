//! The fictitious signature suite of the agility drill (plan rule R10).
//!
//! It exists so every signed format can be shown to carry a suite whose key
//! and signature sizes no real suite has, touching nothing but the registry.
//! It is built from SHA-512 and has no security claim: anyone holding the
//! public key can produce a signature. It is compiled only with the
//! `agility-drill` feature, which no shipped build enables.

use sha2::{Digest, Sha512};

use crate::SigAlg;

fn expand(label: &[u8], parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 64);
    let mut counter: u32 = 0;
    while out.len() < len {
        let mut hash = Sha512::new();
        hash.update(label);
        hash.update(counter.to_be_bytes());
        for part in parts {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        out.extend_from_slice(&hash.finalize());
        counter = counter.wrapping_add(1);
    }
    out.truncate(len);
    out
}

pub(crate) fn public_key(material: &[u8]) -> Vec<u8> {
    expand(
        b"warren/agility-drill/public-key",
        &[material],
        SigAlg::AgilityDrill.public_key_len(),
    )
}

pub(crate) fn sign(public_key: &[u8], message: &[u8]) -> Vec<u8> {
    expand(
        b"warren/agility-drill/signature",
        &[public_key, message],
        SigAlg::AgilityDrill.max_signature_len(),
    )
}

pub(crate) fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    signature == sign(public_key, message).as_slice()
}
