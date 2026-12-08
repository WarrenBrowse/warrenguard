//! Session credentials: the symmetric half of authentication `/v2`.
//!
//! A key holder signs one login with its composite key, and the server
//! answers with a short-lived session: an id and a key. Every later request
//! carries the id and a tag of the request under the key, so a composite
//! signature is paid once per session, never per request.
//!
//! The server keeps no session key at rest: it derives each one from a
//! secret of its own, the audience the session was granted for and the
//! session id, so a store of sessions leaks no credential and a session
//! granted for one audience tags nothing another audience accepts.
//!
//! The tag is HMAC-SHA256 (RFC 2104), compared in constant time.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// Length of a session id.
pub const SESSION_ID_LEN: usize = 16;

/// Length of a session key.
pub const SESSION_KEY_LEN: usize = 32;

/// Length of a request tag.
pub const SESSION_TAG_LEN: usize = 32;

/// Domain of the server's derivation of a session key.
const SESSION_KEY_DOMAIN: &[u8] = b"warren/auth-session/v2";

type Tagger = Hmac<Sha256>;

/// A session key. Zeroized on drop, never printed.
#[derive(Clone)]
pub struct SessionKey(Zeroizing<[u8; SESSION_KEY_LEN]>);

impl core::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SessionKey(..)")
    }
}

impl SessionKey {
    /// A key as the client received it.
    #[must_use]
    pub fn from_bytes(bytes: [u8; SESSION_KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The server's key for `session_id` granted for `audience`, from its
    /// secret `server_secret`.
    #[must_use]
    pub fn derive(server_secret: &[u8], audience: &str, session_id: &[u8; SESSION_ID_LEN]) -> Self {
        let mut mac = keyed(server_secret);
        mac.update(SESSION_KEY_DOMAIN);
        mac.update(&(audience.len() as u64).to_be_bytes());
        mac.update(audience.as_bytes());
        mac.update(session_id);
        let mut key = [0u8; SESSION_KEY_LEN];
        key.copy_from_slice(&mac.finalize().into_bytes());
        Self::from_bytes(key)
    }

    /// The key bytes, to hand to the client once, in the login answer.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; SESSION_KEY_LEN] {
        &self.0
    }

    /// The tag of `message`.
    #[must_use]
    pub fn tag(&self, message: &[u8]) -> [u8; SESSION_TAG_LEN] {
        let mut mac = keyed(self.0.as_slice());
        mac.update(message);
        let mut tag = [0u8; SESSION_TAG_LEN];
        tag.copy_from_slice(&mac.finalize().into_bytes());
        tag
    }

    /// Whether `tag` is the tag of `message`, compared in constant time. A
    /// tag of any other length is `false`.
    #[must_use]
    pub fn verify(&self, message: &[u8], tag: &[u8]) -> bool {
        let mut mac = keyed(self.0.as_slice());
        mac.update(message);
        mac.verify_slice(tag).is_ok()
    }
}

fn keyed(key: &[u8]) -> Tagger {
    // HMAC takes a key of any length (RFC 2104 section 2), so this never
    // fails; the fallback keeps the function total without a panic path.
    Tagger::new_from_slice(key).unwrap_or_else(|_| Tagger::new(&Default::default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tag_is_hmac_sha256_of_rfc_4231_case_2() {
        // RFC 4231 test case 2: key "Jefe", data "what do ya want for nothing?".
        // The session key type holds 32 bytes, so the case runs on the
        // keyed function the tag is built from.
        let mut mac = keyed(b"Jefe");
        mac.update(b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac.finalize().into_bytes()),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn a_tag_verifies_for_its_message_only() {
        let key = SessionKey::from_bytes([7; SESSION_KEY_LEN]);
        let tag = key.tag(b"GET /v1/subscription");
        assert!(key.verify(b"GET /v1/subscription", &tag));
        assert!(!key.verify(b"GET /v1/devices", &tag));
        assert!(!key.verify(b"GET /v1/subscription", &tag[..31]));
        assert!(
            !SessionKey::from_bytes([8; SESSION_KEY_LEN]).verify(b"GET /v1/subscription", &tag)
        );
    }

    #[test]
    fn a_session_key_depends_on_the_secret_the_audience_and_the_id() {
        let id = [1u8; SESSION_ID_LEN];
        let base = SessionKey::derive(b"secret", "api", &id);
        assert_ne!(
            base.as_bytes(),
            SessionKey::derive(b"secret", "forum", &id).as_bytes()
        );
        assert_ne!(
            base.as_bytes(),
            SessionKey::derive(b"other", "api", &id).as_bytes()
        );
        assert_ne!(
            base.as_bytes(),
            SessionKey::derive(b"secret", "api", &[2; SESSION_ID_LEN]).as_bytes()
        );
        assert_eq!(
            base.as_bytes(),
            SessionKey::derive(b"secret", "api", &id).as_bytes()
        );
    }

    #[test]
    fn the_audience_length_separates_audience_from_id() {
        // Without the length, audience "ab" with an id starting 0x63 would
        // collide with audience "abc"; the prefix keeps them apart.
        let mut id = [0u8; SESSION_ID_LEN];
        id[0] = b'c';
        let short = SessionKey::derive(b"s", "ab", &id);
        let long = SessionKey::derive(b"s", "abc", &[0; SESSION_ID_LEN]);
        assert_ne!(short.as_bytes(), long.as_bytes());
    }

    #[test]
    fn a_session_key_prints_no_byte() {
        let printed = format!("{:?}", SessionKey::from_bytes([0xab; SESSION_KEY_LEN]));
        assert_eq!(printed, "SessionKey(..)");
    }
}
