//! Hand-written postcard codec for the two multi-hop datagram frames.
//!
//! The frames are postcard structs, and serde's derive hands their
//! `Vec<u8>` fields to postcard as sequences of `u8`: one serializer push per
//! byte on encode into a vector grown by doubling, and one visitor call per
//! byte on decode. On a full-MTU datagram that is more than a thousand calls
//! per frame, paid on every packet by every client and every exit. This module
//! reads and writes the same bytes with slice copies instead.
//!
//! The bytes are postcard's, exactly: a raw byte for `u8`, raw bytes for the
//! fixed arrays, an unsigned LEB128 varint for `u32`, `u64` and every length
//! prefix. The reader reproduces postcard's rejections one for one, in field
//! order, with the same [`postcard::Error`] value: running out of input is
//! `DeserializeUnexpectedEnd`, a varint longer than its type allows or whose
//! last byte overflows it is `DeserializeBadVarint`. Like postcard, it accepts
//! a non-minimal varint (`0x80 0x00` for zero). The differential tests below
//! keep the serde path as the oracle for both properties.

use postcard::Error;

/// Bytes an unsigned LEB128 varint of `value` occupies (postcard's encoding of
/// every unsigned integer wider than `u8`, and of every length prefix).
pub(crate) const fn varint_len(value: u64) -> usize {
    let mut len = 1;
    let mut rest = value >> 7;
    while rest != 0 {
        len += 1;
        rest >>= 7;
    }
    len
}

/// Append `value` as postcard's unsigned varint. The `u32`, `u64` and `usize`
/// encoders of postcard all produce this same byte string for the same value.
pub(crate) fn push_varint(out: &mut Vec<u8>, value: u64) {
    let mut rest = value;
    while rest >= 0x80 {
        // The cast keeps the low seven bits, the payload of this byte.
        out.push((rest as u8) | 0x80);
        rest >>= 7;
    }
    out.push(rest as u8);
}

/// Append a length-prefixed byte string, as postcard writes a `Vec<u8>`.
pub(crate) fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    push_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// Encoded size of a length-prefixed byte string of `len` bytes.
pub(crate) const fn bytes_len(len: usize) -> usize {
    varint_len(len as u64) + len
}

/// Maximum encoded bytes of a varint for an integer of `bits` bits, and the
/// largest value its last byte may carry: postcard's `varint_max` and
/// `max_of_last_byte`.
const fn varint_bounds(bits: u32) -> (usize, u8) {
    let max_bytes = bits.div_ceil(7) as usize;
    let max_last = (1u8 << (bits % 7)) - 1;
    (max_bytes, max_last)
}

/// A cursor over an input frame. Every read fails closed, leaving the error
/// postcard would have returned at the same field.
pub(crate) struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(input: &'a [u8]) -> Self {
        Self { rest: input }
    }

    /// `true` once every input byte has been consumed.
    pub(crate) const fn is_empty(&self) -> bool {
        self.rest.is_empty()
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        if self.rest.len() < len {
            return Err(Error::DeserializeUnexpectedEnd);
        }
        let (head, tail) = self.rest.split_at(len);
        self.rest = tail;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        let (&first, tail) = self
            .rest
            .split_first()
            .ok_or(Error::DeserializeUnexpectedEnd)?;
        self.rest = tail;
        Ok(first)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// postcard's `try_take_varint_*` for an integer of `bits` bits: at most
    /// `ceil(bits / 7)` bytes, the last of which must not overflow the type.
    fn varint(&mut self, bits: u32) -> Result<u64, Error> {
        let (max_bytes, max_last) = varint_bounds(bits);
        let mut out = 0u64;
        for i in 0..max_bytes {
            let byte = self.u8()?;
            out |= u64::from(byte & 0x7f) << (7 * i);
            if byte & 0x80 == 0 {
                if i == max_bytes - 1 && byte > max_last {
                    return Err(Error::DeserializeBadVarint);
                }
                return Ok(out);
            }
        }
        Err(Error::DeserializeBadVarint)
    }

    pub(crate) fn varint_u32(&mut self) -> Result<u32, Error> {
        // Lossless: five bytes at most, the last capped at 0x0f.
        self.varint(u32::BITS).map(|v| v as u32)
    }

    pub(crate) fn varint_u64(&mut self) -> Result<u64, Error> {
        self.varint(u64::BITS)
    }

    /// A length prefix, read as postcard reads a `usize`: at the target's
    /// pointer width, so a 32-bit build refuses the same prefixes postcard
    /// refuses there.
    fn varint_usize(&mut self) -> Result<usize, Error> {
        // Lossless: the read is bounded to `usize::BITS` bits.
        self.varint(usize::BITS).map(|v| v as usize)
    }

    /// A length-prefixed byte string, as postcard reads a `Vec<u8>`. A prefix
    /// longer than the remaining input is `DeserializeUnexpectedEnd`, which is
    /// where postcard's element-by-element read of the same input stops.
    pub(crate) fn bytes(&mut self) -> Result<Vec<u8>, Error> {
        let len = self.varint_usize()?;
        Ok(self.take(len)?.to_vec())
    }
}

/// Differential proof that the hand codec is the serde/postcard codec: the
/// derive-driven encoder and decoder the frames shipped with are kept here, as
/// they were, and every test compares the new path against them for the bytes
/// produced and for the verdict on any input, including the exact error.
#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::errors::MultihopError;
    use crate::session::ExitId;
    use crate::{
        WARREN_HPKE_VERSION, WARREN_HPKE_VERSION_V2, WarrenMultihopFrame, WarrenMultihopFrameV2,
    };

    const MAX_FRAME_SIZE: usize = 65536;

    fn oracle_encode_v1(frame: &WarrenMultihopFrame) -> Vec<u8> {
        postcard::to_stdvec(frame).expect("postcard encodes a frame into a Vec")
    }

    fn oracle_encode_v2(frame: &WarrenMultihopFrameV2) -> Vec<u8> {
        postcard::to_stdvec(frame).expect("postcard encodes a frame into a Vec")
    }

    fn oracle_decode_v1(bytes: &[u8]) -> Result<WarrenMultihopFrame, MultihopError> {
        if bytes.len() > MAX_FRAME_SIZE {
            return Err(MultihopError::Decode(
                postcard::Error::DeserializeUnexpectedEnd,
            ));
        }
        let (frame, rest): (WarrenMultihopFrame, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(MultihopError::from)?;
        if !rest.is_empty() {
            return Err(MultihopError::TrailingBytes);
        }
        if frame.version != WARREN_HPKE_VERSION {
            return Err(MultihopError::UnsupportedVersion {
                got: frame.version,
                expected: WARREN_HPKE_VERSION,
            });
        }
        Ok(frame)
    }

    fn oracle_decode_v2(bytes: &[u8]) -> Result<WarrenMultihopFrameV2, MultihopError> {
        if bytes.len() > MAX_FRAME_SIZE {
            return Err(MultihopError::Decode(
                postcard::Error::DeserializeUnexpectedEnd,
            ));
        }
        let (frame, rest): (WarrenMultihopFrameV2, &[u8]) =
            postcard::take_from_bytes(bytes).map_err(MultihopError::from)?;
        if !rest.is_empty() {
            return Err(MultihopError::TrailingBytes);
        }
        if frame.version != WARREN_HPKE_VERSION_V2 {
            return Err(MultihopError::UnsupportedVersion {
                got: frame.version,
                expected: WARREN_HPKE_VERSION_V2,
            });
        }
        Ok(frame)
    }

    /// A decode verdict reduced to something comparable: `MultihopError` has
    /// no `PartialEq`, and the frame decoders only ever return these variants.
    #[derive(Debug, PartialEq, Eq)]
    enum Verdict<T> {
        Frame(T),
        Decode(postcard::Error),
        Trailing,
        Version { got: u8, expected: u8 },
    }

    fn verdict<T>(result: Result<T, MultihopError>) -> Verdict<T> {
        match result {
            Ok(frame) => Verdict::Frame(frame),
            Err(MultihopError::Decode(e)) => Verdict::Decode(e),
            Err(MultihopError::TrailingBytes) => Verdict::Trailing,
            Err(MultihopError::UnsupportedVersion { got, expected }) => {
                Verdict::Version { got, expected }
            }
            Err(other) => panic!("a frame decoder returned a foreign error: {other:?}"),
        }
    }

    fn assert_same_verdict(bytes: &[u8]) {
        assert_eq!(
            verdict(WarrenMultihopFrame::decode(bytes)),
            verdict(oracle_decode_v1(bytes)),
            "/v1 verdict differs from postcard on {} bytes",
            bytes.len()
        );
        assert_eq!(
            verdict(WarrenMultihopFrameV2::decode(bytes)),
            verdict(oracle_decode_v2(bytes)),
            "/v2 verdict differs from postcard on {} bytes",
            bytes.len()
        );
    }

    /// Integers that sit on every varint width boundary, where an off-by-one in
    /// the length or the continuation bit would show.
    fn boundary_u64() -> impl Strategy<Value = u64> {
        let edges = (0..10u32).flat_map(|k| {
            let base = 1u64 << (7 * k);
            [base.wrapping_sub(1), base, base.wrapping_add(1)]
        });
        let edges: Vec<u64> = edges.chain([u64::MAX, u64::MAX - 1]).collect();
        prop_oneof![proptest::sample::select(edges), any::<u64>()]
    }

    fn boundary_u32() -> impl Strategy<Value = u32> {
        boundary_u64().prop_map(|v| v as u32)
    }

    /// Payload lengths: empty, the datapath sizes, and arbitrary.
    fn payload() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            Just(Vec::new()),
            proptest::collection::vec(any::<u8>(), 1..=200),
            proptest::collection::vec(any::<u8>(), 1150..=1400),
        ]
    }

    fn arb_v1() -> impl Strategy<Value = WarrenMultihopFrame> {
        (
            prop_oneof![Just(WARREN_HPKE_VERSION), any::<u8>()],
            any::<[u8; 16]>(),
            boundary_u32(),
            boundary_u64(),
            any::<[u8; 32]>(),
            any::<[u8; 16]>(),
            payload(),
        )
            .prop_map(
                |(version, exit_id, epoch, seq, encapsulated_key, aead_tag, ciphertext)| {
                    WarrenMultihopFrame {
                        version,
                        exit_id: ExitId::from_bytes(exit_id),
                        epoch,
                        seq,
                        encapsulated_key,
                        aead_tag,
                        ciphertext,
                    }
                },
            )
    }

    fn arb_v2() -> impl Strategy<Value = WarrenMultihopFrameV2> {
        (
            prop_oneof![Just(WARREN_HPKE_VERSION_V2), any::<u8>()],
            any::<[u8; 16]>(),
            boundary_u32(),
            boundary_u64(),
            any::<[u8; 32]>(),
            prop_oneof![
                Just(Vec::new()),
                proptest::collection::vec(any::<u8>(), 1088..=1088),
                proptest::collection::vec(any::<u8>(), 1..=200),
            ],
            any::<[u8; 16]>(),
            payload(),
        )
            .prop_map(
                |(version, exit_id, epoch, seq, encapsulated_key, pq_ct, aead_tag, ciphertext)| {
                    WarrenMultihopFrameV2 {
                        version,
                        exit_id: ExitId::from_bytes(exit_id),
                        epoch,
                        seq,
                        encapsulated_key,
                        pq_ct,
                        aead_tag,
                        ciphertext,
                    }
                },
            )
    }

    /// One structural damage to a valid encoding: the classes a hostile relay
    /// or a lossy carrier can produce.
    #[derive(Debug, Clone)]
    enum Damage {
        Truncate(prop::sample::Index),
        Append(Vec<u8>),
        Overwrite(prop::sample::Index, u8),
        Insert(prop::sample::Index, Vec<u8>),
        Remove(prop::sample::Index, prop::sample::Index),
    }

    fn damage() -> impl Strategy<Value = Damage> {
        let tail = || proptest::collection::vec(any::<u8>(), 1..=12);
        prop_oneof![
            any::<prop::sample::Index>().prop_map(Damage::Truncate),
            tail().prop_map(Damage::Append),
            (any::<prop::sample::Index>(), any::<u8>()).prop_map(|(i, b)| Damage::Overwrite(i, b)),
            (any::<prop::sample::Index>(), tail()).prop_map(|(i, t)| Damage::Insert(i, t)),
            (any::<prop::sample::Index>(), any::<prop::sample::Index>())
                .prop_map(|(i, n)| Damage::Remove(i, n)),
        ]
    }

    fn apply(mut bytes: Vec<u8>, damage: &Damage) -> Vec<u8> {
        let len = bytes.len();
        match damage {
            Damage::Truncate(i) => bytes.truncate(i.index(len + 1)),
            Damage::Append(tail) => bytes.extend_from_slice(tail),
            Damage::Overwrite(i, b) => {
                if len > 0 {
                    bytes[i.index(len)] = *b;
                }
            }
            Damage::Insert(i, t) => {
                let at = i.index(len + 1);
                bytes.splice(at..at, t.iter().copied());
            }
            Damage::Remove(i, n) => {
                let at = i.index(len + 1);
                let end = (at + n.index(9)).min(len);
                bytes.drain(at..end);
            }
        }
        bytes
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 4096, ..ProptestConfig::default() })]

        #[test]
        fn v1_encode_is_byte_identical_to_postcard(frame in arb_v1()) {
            prop_assert_eq!(frame.encode().expect("encode"), oracle_encode_v1(&frame));
        }

        #[test]
        fn v2_encode_is_byte_identical_to_postcard(frame in arb_v2()) {
            prop_assert_eq!(frame.encode().expect("encode"), oracle_encode_v2(&frame));
        }

        #[test]
        fn v1_decode_of_a_damaged_frame_matches_postcard(frame in arb_v1(), hits in proptest::collection::vec(damage(), 0..=3)) {
            let bytes = hits.iter().fold(oracle_encode_v1(&frame), apply);
            assert_same_verdict(&bytes);
        }

        #[test]
        fn v2_decode_of_a_damaged_frame_matches_postcard(frame in arb_v2(), hits in proptest::collection::vec(damage(), 0..=3)) {
            let bytes = hits.iter().fold(oracle_encode_v2(&frame), apply);
            assert_same_verdict(&bytes);
        }

        #[test]
        fn decode_of_arbitrary_bytes_matches_postcard(bytes in proptest::collection::vec(any::<u8>(), 0..=512)) {
            assert_same_verdict(&bytes);
        }

        /// A plausible header (either version byte, an exit id) followed by
        /// bytes heavy in continuation bits, so the varint and length-prefix
        /// readers are exercised far more than uniform noise reaches them.
        #[test]
        fn decode_of_varint_heavy_input_matches_postcard(
            version in 0u8..=3,
            exit_id in any::<[u8; 16]>(),
            tail in proptest::collection::vec(prop_oneof![0x80u8..=0xff, 0u8..=0x7f, Just(0x7f), Just(0x80), Just(0x0f), Just(0x10), Just(0x01), Just(0x02)], 0..=96),
        ) {
            let mut bytes = vec![version];
            bytes.extend_from_slice(&exit_id);
            bytes.extend_from_slice(&tail);
            assert_same_verdict(&bytes);
        }
    }

    fn v1_frame(len: usize) -> WarrenMultihopFrame {
        WarrenMultihopFrame {
            version: WARREN_HPKE_VERSION,
            exit_id: ExitId::from_bytes([0xa1; 16]),
            epoch: 300,
            seq: 1 << 40,
            encapsulated_key: [0x02; 32],
            aead_tag: [0x03; 16],
            ciphertext: (0..len).map(|i| i as u8).collect(),
        }
    }

    fn v2_frame(pq_len: usize, len: usize) -> WarrenMultihopFrameV2 {
        WarrenMultihopFrameV2 {
            version: WARREN_HPKE_VERSION_V2,
            exit_id: ExitId::from_bytes([0xa2; 16]),
            epoch: 300,
            seq: 1 << 40,
            encapsulated_key: [0x02; 32],
            pq_ct: vec![0x05; pq_len],
            aead_tag: [0x03; 16],
            ciphertext: (0..len).map(|i| i as u8).collect(),
        }
    }

    /// Every truncation of a full-MTU frame, setup-sized for `/v2`: the
    /// first bytes postcard runs out on are every field boundary in turn.
    #[test]
    fn every_prefix_of_a_full_frame_gets_the_postcard_verdict() {
        let v1 = oracle_encode_v1(&v1_frame(1300));
        let v2 = oracle_encode_v2(&v2_frame(1088, 1300));
        for bytes in [&v1, &v2] {
            for end in 0..=bytes.len() {
                assert_same_verdict(&bytes[..end]);
            }
        }
    }

    /// The 64 KiB input cap: a frame encoding to exactly the cap decodes, one
    /// byte more is refused before parsing, on both decoders.
    #[test]
    fn the_input_size_cap_sits_where_it_sat() {
        let at_cap_v1 = {
            let probe = oracle_encode_v1(&v1_frame(0)).len();
            let mut len = MAX_FRAME_SIZE - probe;
            while oracle_encode_v1(&v1_frame(len)).len() > MAX_FRAME_SIZE {
                len -= 1;
            }
            v1_frame(len)
        };
        let bytes = at_cap_v1.encode().expect("encode");
        assert_eq!(bytes.len(), MAX_FRAME_SIZE);
        assert_eq!(bytes, oracle_encode_v1(&at_cap_v1));
        assert_eq!(
            verdict(WarrenMultihopFrame::decode(&bytes)),
            Verdict::Frame(at_cap_v1)
        );
        assert_same_verdict(&bytes);

        let mut over = bytes;
        over.push(0);
        assert_same_verdict(&over);
        assert_eq!(
            verdict(WarrenMultihopFrame::decode(&over)),
            Verdict::Decode(postcard::Error::DeserializeUnexpectedEnd)
        );

        let big_v2 = v2_frame(1088, MAX_FRAME_SIZE);
        let bytes = big_v2.encode().expect("encode");
        assert_eq!(bytes, oracle_encode_v2(&big_v2));
        assert_same_verdict(&bytes);
    }

    /// Hand-built varints at the edges of what postcard accepts: a
    /// non-minimal zero is a valid epoch, a fifth byte above 0x0f or a sixth
    /// byte is not, a ten-byte length prefix decodes only if its last byte is
    /// 0 or 1, and an eleventh byte never does.
    #[test]
    fn varint_edges_get_the_postcard_verdict() {
        let mut head = vec![WARREN_HPKE_VERSION];
        head.extend_from_slice(&[0xa1; 16]);
        let body = |epoch: &[u8], seq: &[u8], len: &[u8], payload: &[u8]| {
            let mut b = head.clone();
            b.extend_from_slice(epoch);
            b.extend_from_slice(seq);
            b.extend_from_slice(&[0x02; 32]);
            b.extend_from_slice(&[0x03; 16]);
            b.extend_from_slice(len);
            b.extend_from_slice(payload);
            b
        };
        let cases = [
            body(&[0x80, 0x00], &[0x00], &[0x00], &[]),
            body(&[0xff, 0xff, 0xff, 0xff, 0x0f], &[0x00], &[0x00], &[]),
            body(&[0xff, 0xff, 0xff, 0xff, 0x10], &[0x00], &[0x00], &[]),
            body(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x00], &[0x00], &[0x00], &[]),
            body(
                &[0x00],
                &[0xff; 9].iter().copied().chain([0x01]).collect::<Vec<_>>(),
                &[0x00],
                &[],
            ),
            body(
                &[0x00],
                &[0xff; 9].iter().copied().chain([0x02]).collect::<Vec<_>>(),
                &[0x00],
                &[],
            ),
            body(&[0x00], &[0x80; 10], &[0x00], &[]),
            body(&[0x00], &[0x00], &[0x83, 0x00], &[1, 2, 3]),
            body(&[0x00], &[0x00], &[0x04], &[1, 2, 3]),
            body(&[0x00], &[0x00], &[0x02], &[1, 2, 3]),
            body(
                &[0x00],
                &[0x00],
                &[0xff; 9].iter().copied().chain([0x01]).collect::<Vec<_>>(),
                &[1],
            ),
            body(&[0x00], &[0x00], &[0x80; 10], &[]),
        ];
        for bytes in &cases {
            assert_same_verdict(bytes);
        }
        assert!(matches!(
            verdict(WarrenMultihopFrame::decode(&cases[0])),
            Verdict::Frame(f) if f.epoch == 0
        ));
        assert_eq!(
            verdict(WarrenMultihopFrame::decode(&cases[2])),
            Verdict::Decode(postcard::Error::DeserializeBadVarint)
        );
        assert_eq!(
            verdict(WarrenMultihopFrame::decode(&cases[9])),
            Verdict::Trailing
        );
    }

    /// A version mismatch is reported only for an otherwise well-formed frame:
    /// a truncated or over-long one with the wrong version byte still gets the
    /// structural error first, as it did through postcard.
    #[test]
    fn a_structural_error_outranks_a_wrong_version() {
        let mut wrong = v1_frame(40);
        wrong.version = WARREN_HPKE_VERSION_V2;
        let bytes = oracle_encode_v1(&wrong);
        assert_eq!(
            verdict(WarrenMultihopFrame::decode(&bytes)),
            Verdict::Version {
                got: WARREN_HPKE_VERSION_V2,
                expected: WARREN_HPKE_VERSION
            }
        );
        assert_eq!(
            verdict(WarrenMultihopFrame::decode(&bytes[..bytes.len() - 1])),
            Verdict::Decode(postcard::Error::DeserializeUnexpectedEnd)
        );
        let mut longer = bytes;
        longer.push(0);
        assert_eq!(
            verdict(WarrenMultihopFrame::decode(&longer)),
            Verdict::Trailing
        );
        assert_same_verdict(&longer);
    }

    /// One allocation of the exact frame size: the encoder must never grow its
    /// buffer, which is what the serde path did on every packet.
    #[test]
    fn encode_allocates_exactly_the_frame() {
        let v1 = v1_frame(1300).encode().expect("encode");
        assert_eq!(v1.capacity(), v1.len());
        let v2 = v2_frame(1088, 1300).encode().expect("encode");
        assert_eq!(v2.capacity(), v2.len());
    }

    #[test]
    fn varint_len_counts_what_push_varint_writes() {
        for value in [
            0,
            1,
            127,
            128,
            16_383,
            16_384,
            u64::from(u32::MAX),
            u64::MAX,
        ] {
            let mut out = Vec::new();
            push_varint(&mut out, value);
            assert_eq!(out.len(), varint_len(value), "value {value}");
            assert_eq!(out, postcard::to_stdvec(&value).expect("postcard u64"));
        }
    }
}
