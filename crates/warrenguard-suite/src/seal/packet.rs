//! The authenticated cipher a session seals each datagram with:
//! ChaCha20-Poly1305 under a key used for one packet only, with the all-zero
//! nonce. A fixed nonce is safe because no key ever seals twice: each one is
//! exported or derived from the session under an info naming the packet
//! (its epoch, sequence number and direction).

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};

use super::SealError;

/// Length of a per-packet key.
pub const PACKET_KEY_LEN: usize = 32;

/// Length of the authentication tag.
pub const PACKET_TAG_LEN: usize = 16;

const NONCE_ZERO: [u8; 12] = [0u8; 12];

/// Encrypts `buf` in place under `key` and `aad`, and returns the tag.
///
/// # Errors
///
/// [`SealError::Seal`] for a buffer longer than the cipher accepts.
pub fn seal_packet(
    key: &[u8; PACKET_KEY_LEN],
    aad: &[u8],
    buf: &mut [u8],
) -> Result<[u8; PACKET_TAG_LEN], SealError> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt_in_place_detached(Nonce::from_slice(&NONCE_ZERO), aad, buf)
        .map(Into::into)
        .map_err(|_| SealError::Seal)
}

/// Decrypts `buf` in place under `key` and `aad`, checking `tag`.
///
/// # Errors
///
/// [`SealError::Open`] when the tag does not authenticate; `buf` is then
/// left in an unspecified state and must not be used.
pub fn open_packet(
    key: &[u8; PACKET_KEY_LEN],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; PACKET_TAG_LEN],
) -> Result<(), SealError> {
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt_in_place_detached(
            Nonce::from_slice(&NONCE_ZERO),
            aad,
            buf,
            Tag::from_slice(tag),
        )
        .map_err(|_| SealError::Open)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_opens_under_its_key_and_aad_only() {
        let key = [0x42; PACKET_KEY_LEN];
        let mut buf = b"datagram".to_vec();
        let tag = seal_packet(&key, b"aad", &mut buf).expect("seal");
        assert_ne!(buf, b"datagram");

        let mut wrong_aad = buf.clone();
        assert_eq!(
            open_packet(&key, b"aaz", &mut wrong_aad, &tag),
            Err(SealError::Open)
        );
        let mut wrong_key = buf.clone();
        assert_eq!(
            open_packet(&[0x43; PACKET_KEY_LEN], b"aad", &mut wrong_key, &tag),
            Err(SealError::Open)
        );
        open_packet(&key, b"aad", &mut buf, &tag).expect("open");
        assert_eq!(buf, b"datagram");
    }

    /// The bytes themselves are pinned by the session vectors of the formats
    /// that seal with this cipher (`multihop_frame.json`,
    /// `pq_hpke_seal_v2.json`).
    #[test]
    fn a_flipped_tag_bit_is_refused() {
        let key = [0x07; PACKET_KEY_LEN];
        let mut buf = vec![0u8; 64];
        let mut tag = seal_packet(&key, b"", &mut buf).expect("seal");
        tag[0] ^= 1;
        assert_eq!(open_packet(&key, b"", &mut buf, &tag), Err(SealError::Open));
    }
}
