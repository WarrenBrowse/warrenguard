//! Minimal TLS ClientHello parsing: extracts only the fields JA4 needs
//! (RFC 8446 s4.1.2).

use crate::error::Ja4Error;
use crate::ja4::is_grease;

/// JA4-relevant fields extracted from a TLS ClientHello.
pub struct ClientHelloInfo {
    /// Effective TLS version: the highest non-GREASE value from the
    /// `supported_versions` extension, else the `legacy_version` field.
    pub tls_version: u16,
    /// Whether a `server_name` (SNI, ext `0x0000`) extension is present.
    pub has_sni: bool,
    /// Cipher suites in wire order (GREASE not yet filtered).
    pub cipher_suites: Vec<u16>,
    /// Extension types in wire order (GREASE not yet filtered).
    pub extensions: Vec<u16>,
    /// ALPN protocol strings (ext `0x0010`) in order.
    pub alpn: Vec<Vec<u8>>,
    /// Signature algorithms (ext `0x000d`) in order.
    pub sig_algs: Vec<u16>,
    /// Supported groups (ext `0x000a`) in wire order. Not a JA4 input: read to
    /// check which key exchanges a client offers, and in which order.
    pub supported_groups: Vec<u16>,
    /// Key share entries (ext `0x0033`) in wire order. Not a JA4 input either.
    pub key_shares: Vec<KeyShareEntry>,
}

/// One entry of a ClientHello `key_share` extension: the group and the length
/// of the share the client sent for it (the share bytes are not kept).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyShareEntry {
    /// The named group the share is for.
    pub group: u16,
    /// Length of the share in bytes.
    pub len: usize,
}

/// Cursor over a byte buffer with fallible big-endian reads.
struct Reader<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, p: 0 }
    }
    fn u8(&mut self) -> Result<u8, Ja4Error> {
        let v = *self.b.get(self.p).ok_or(Ja4Error::MalformedClientHello)?;
        self.p += 1;
        Ok(v)
    }
    fn u16(&mut self) -> Result<u16, Ja4Error> {
        Ok(u16::from_be_bytes([self.u8()?, self.u8()?]))
    }
    fn u24(&mut self) -> Result<u32, Ja4Error> {
        Ok(u32::from_be_bytes([0, self.u8()?, self.u8()?, self.u8()?]))
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], Ja4Error> {
        let s = self
            .b
            .get(self.p..self.p + n)
            .ok_or(Ja4Error::MalformedClientHello)?;
        self.p += n;
        Ok(s)
    }
    fn remaining(&self) -> usize {
        self.b.len().saturating_sub(self.p)
    }
}

/// Parses the JA4-relevant fields of a ClientHello handshake message.
///
/// # Errors
///
/// [`Ja4Error::NoClientHello`] if the handshake is not a ClientHello;
/// [`Ja4Error::MalformedClientHello`] on a structural parse failure.
pub fn parse_client_hello(hs: &[u8]) -> Result<ClientHelloInfo, Ja4Error> {
    let mut r = Reader::new(hs);
    if r.u8()? != 0x01 {
        return Err(Ja4Error::NoClientHello); // handshake type != ClientHello
    }
    let _body_len = r.u24()?;
    let legacy_version = r.u16()?;
    r.take(32)?; // random
    let sid_len = usize::from(r.u8()?);
    r.take(sid_len)?; // session_id
    let cs_len = usize::from(r.u16()?);
    let cipher_suites = u16_list(r.take(cs_len)?)?;
    let cm_len = usize::from(r.u8()?);
    r.take(cm_len)?; // compression_methods

    let mut extensions = Vec::new();
    let mut has_sni = false;
    let mut alpn = Vec::new();
    let mut sig_algs = Vec::new();
    let mut supported_groups = Vec::new();
    let mut key_shares = Vec::new();
    let mut tls_version = legacy_version;

    if r.remaining() >= 2 {
        let ext_total = usize::from(r.u16()?);
        let mut e = Reader::new(r.take(ext_total)?);
        while e.remaining() >= 4 {
            let ext_type = e.u16()?;
            let ext_len = usize::from(e.u16()?);
            let data = e.take(ext_len)?;
            extensions.push(ext_type);
            match ext_type {
                0x0000 => has_sni = true,
                0x0010 => alpn = parse_alpn(data)?,
                // signature_algorithms: 2-byte list length, then the u16 list.
                0x000d => sig_algs = u16_list(data.get(2..).unwrap_or_default())?,
                // supported_groups: 2-byte list length, then the u16 list.
                0x000a => supported_groups = u16_list(data.get(2..).unwrap_or_default())?,
                0x0033 => key_shares = parse_key_shares(data)?,
                0x002b => {
                    tls_version = highest_supported_version(data).unwrap_or(legacy_version);
                }
                _ => {}
            }
        }
    }

    Ok(ClientHelloInfo {
        tls_version,
        has_sni,
        cipher_suites,
        extensions,
        alpn,
        sig_algs,
        supported_groups,
        key_shares,
    })
}

fn parse_key_shares(data: &[u8]) -> Result<Vec<KeyShareEntry>, Ja4Error> {
    // key_share (ClientHello form): u16 list length, then
    // [u16 group, u16 share length, share]*.
    let mut r = Reader::new(data);
    let list_len = usize::from(r.u16()?);
    let mut inner = Reader::new(r.take(list_len)?);
    let mut out = Vec::new();
    while inner.remaining() > 0 {
        let group = inner.u16()?;
        let len = usize::from(inner.u16()?);
        inner.take(len)?;
        out.push(KeyShareEntry { group, len });
    }
    Ok(out)
}

fn u16_list(b: &[u8]) -> Result<Vec<u16>, Ja4Error> {
    if !b.len().is_multiple_of(2) {
        return Err(Ja4Error::MalformedClientHello);
    }
    Ok(b.chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect())
}

fn parse_alpn(data: &[u8]) -> Result<Vec<Vec<u8>>, Ja4Error> {
    // ALPN ext: u16 list length, then [u8 proto_len + proto bytes]*.
    let mut r = Reader::new(data);
    let list_len = usize::from(r.u16()?);
    let mut inner = Reader::new(r.take(list_len)?);
    let mut out = Vec::new();
    while inner.remaining() >= 1 {
        let l = usize::from(inner.u8()?);
        out.push(inner.take(l)?.to_vec());
    }
    Ok(out)
}

fn highest_supported_version(data: &[u8]) -> Option<u16> {
    // supported_versions (ClientHello form): u8 list length, then [u16]*.
    let list_len = usize::from(*data.first()?);
    let list = data.get(1..1 + list_len)?;
    list.chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .filter(|v| !is_grease(*v))
        .max()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ClientHello carrying only the two extensions under test, built by hand
    /// so the parser is checked against bytes it did not produce.
    fn hello_with_groups_and_shares() -> Vec<u8> {
        let mut ext = Vec::new();
        // supported_groups: 2-byte list length, then the u16 list.
        ext.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x11, 0xec, 0x00, 0x1d]);
        // key_share (ClientHello form): 2-byte list length, then entries of
        // group (2) || share length (2) || share.
        let shares: Vec<u8> = vec![
            0x11, 0xec, 0x00, 0x03, 0xaa, 0xbb, 0xcc, 0x00, 0x1d, 0x00, 0x02, 0xdd, 0xee,
        ];
        ext.extend_from_slice(&[0x00, 0x33]);
        ext.extend_from_slice(&u16::try_from(shares.len() + 2).unwrap().to_be_bytes());
        ext.extend_from_slice(&u16::try_from(shares.len()).unwrap().to_be_bytes());
        ext.extend_from_slice(&shares);

        let mut body = vec![0x03, 0x03];
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session_id
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // one cipher suite
        body.extend_from_slice(&[0x01, 0x00]); // null compression
        body.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
        body.extend_from_slice(&ext);

        let mut hs = vec![0x01];
        hs.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
        hs.extend_from_slice(&body);
        hs
    }

    #[test]
    fn parses_supported_groups_and_key_share_entries_in_wire_order() {
        let info = parse_client_hello(&hello_with_groups_and_shares()).expect("parses");
        assert_eq!(info.supported_groups, [0x11ec, 0x001d]);
        assert_eq!(
            info.key_shares,
            [
                KeyShareEntry {
                    group: 0x11ec,
                    len: 3
                },
                KeyShareEntry {
                    group: 0x001d,
                    len: 2
                }
            ]
        );
    }

    #[test]
    fn a_key_share_entry_longer_than_its_extension_is_malformed() {
        let mut hs = hello_with_groups_and_shares();
        // The last share claims 2 bytes; make it claim 3 so it overruns.
        let at = hs.len() - 3;
        hs[at] = 0x03;
        assert!(matches!(
            parse_client_hello(&hs),
            Err(Ja4Error::MalformedClientHello)
        ));
    }
}
