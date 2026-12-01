//! The few IPv4 and UDP header reads and writes the consent path needs.
//!
//! Every read is bounds-checked and constant time in the packet length:
//! it runs on every packet of the tunnel while the feature is on.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::ops::Range;

const IPV4_MIN_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const PROTO_UDP: u8 = 17;
const DEFAULT_TTL: u8 = 64;
/// Don't Fragment: a NAT-PMP request is far below any tunnel MTU.
const FLAG_DF: u16 = 0x4000;
const FLAG_MF: u16 = 0x2000;
const FRAGMENT_OFFSET_MASK: u16 = 0x1fff;

/// The UDP view of an unfragmented IPv4 packet, or of the first fragment of
/// one (`more_fragments` set).
#[derive(Clone, Copy)]
pub(crate) struct Udp4 {
    pub(crate) src: Ipv4Addr,
    pub(crate) dst: Ipv4Addr,
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) more_fragments: bool,
    payload_start: usize,
    payload_end: usize,
}

impl Udp4 {
    pub(crate) fn payload(&self) -> Range<usize> {
        self.payload_start..self.payload_end
    }
}

/// Parses `packet` as IPv4 carrying UDP. `None` for anything else, including
/// a non-first fragment, whose ports are not in the packet.
pub(crate) fn parse_udp4(packet: &[u8]) -> Option<Udp4> {
    let first = *packet.first()?;
    if first >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(first & 0x0f) * 4;
    if header_len < IPV4_MIN_HEADER || packet.len() < header_len + UDP_HEADER {
        return None;
    }
    if packet[9] != PROTO_UDP {
        return None;
    }
    let flags = u16::from_be_bytes([packet[6], packet[7]]);
    if flags & FRAGMENT_OFFSET_MASK != 0 {
        return None;
    }
    let total = usize::from(u16::from_be_bytes([packet[2], packet[3]])).min(packet.len());
    let udp_len = usize::from(u16::from_be_bytes([
        packet[header_len + 4],
        packet[header_len + 5],
    ]));
    if udp_len < UDP_HEADER || total < header_len + UDP_HEADER {
        return None;
    }
    let ip = |at: usize| Ipv4Addr::new(packet[at], packet[at + 1], packet[at + 2], packet[at + 3]);
    Some(Udp4 {
        src: ip(12),
        dst: ip(16),
        src_port: u16::from_be_bytes([packet[header_len], packet[header_len + 1]]),
        dst_port: u16::from_be_bytes([packet[header_len + 2], packet[header_len + 3]]),
        more_fragments: flags & FLAG_MF != 0,
        payload_start: header_len + UDP_HEADER,
        payload_end: (header_len + udp_len).min(total),
    })
}

/// An IPv4/UDP packet from `src` to `dst` carrying `payload`, with both
/// checksums filled in.
///
/// # Panics
///
/// Never for the payloads this crate builds (a NAT-PMP request and its
/// credential trailer, well under 64 KiB); a larger payload is a caller bug.
pub(crate) fn build_udp4(src: SocketAddrV4, dst: SocketAddrV4, payload: &[u8]) -> Vec<u8> {
    let udp_len = UDP_HEADER + payload.len();
    let total = IPV4_MIN_HEADER + udp_len;
    let total16 = u16::try_from(total).expect("a NAT-PMP datagram fits an IPv4 packet");
    let udp_len16 = u16::try_from(udp_len).expect("a NAT-PMP datagram fits a UDP length");

    let mut p = Vec::with_capacity(total);
    p.extend_from_slice(&[0x45, 0]);
    p.extend_from_slice(&total16.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&FLAG_DF.to_be_bytes());
    p.extend_from_slice(&[DEFAULT_TTL, PROTO_UDP, 0, 0]);
    p.extend_from_slice(&src.ip().octets());
    p.extend_from_slice(&dst.ip().octets());
    let ip_sum = checksum(&[&p[..IPV4_MIN_HEADER]]);
    p[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    p.extend_from_slice(&src.port().to_be_bytes());
    p.extend_from_slice(&dst.port().to_be_bytes());
    p.extend_from_slice(&udp_len16.to_be_bytes());
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(payload);

    let mut pseudo = [0u8; 12];
    pseudo[..4].copy_from_slice(&src.ip().octets());
    pseudo[4..8].copy_from_slice(&dst.ip().octets());
    pseudo[9] = PROTO_UDP;
    pseudo[10..12].copy_from_slice(&udp_len16.to_be_bytes());
    let udp_sum = match checksum(&[&pseudo, &p[IPV4_MIN_HEADER..]]) {
        // RFC 768: a computed zero is sent as all ones, zero meaning "none".
        0 => 0xffff,
        sum => sum,
    };
    p[IPV4_MIN_HEADER + 6..IPV4_MIN_HEADER + 8].copy_from_slice(&udp_sum.to_be_bytes());
    p
}

/// The Internet checksum (RFC 1071) over the concatenation of `parts`, each
/// of even length except possibly the last.
fn checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    for part in parts {
        let mut chunks = part.chunks_exact(2);
        for pair in &mut chunks {
            sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        if let [last] = chunks.remainder() {
            sum += u32::from(u16::from_be_bytes([*last, 0]));
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // The fold above leaves at most 16 bits.
    !(u16::try_from(sum).unwrap_or(u16::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 66, 3, 7), 47_001);
    const DST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 66, 0, 1), 5351);

    #[test]
    fn a_built_packet_parses_back_to_its_addresses_ports_and_payload() {
        let packet = build_udp4(SRC, DST, b"payload!");
        let udp = parse_udp4(&packet).expect("a built packet is IPv4/UDP");
        assert_eq!((udp.src, udp.src_port), (*SRC.ip(), SRC.port()));
        assert_eq!((udp.dst, udp.dst_port), (*DST.ip(), DST.port()));
        assert_eq!(&packet[udp.payload()], b"payload!");
        assert!(!udp.more_fragments);
    }

    #[test]
    fn a_built_packet_carries_valid_ip_and_udp_checksums() {
        let packet = build_udp4(SRC, DST, b"odd");
        assert_eq!(
            checksum(&[&packet[..20]]),
            0,
            "the IPv4 header must verify, or the exit's kernel drops the request"
        );
        let mut pseudo = [0u8; 12];
        pseudo[..4].copy_from_slice(&SRC.ip().octets());
        pseudo[4..8].copy_from_slice(&DST.ip().octets());
        pseudo[9] = PROTO_UDP;
        pseudo[10..12].copy_from_slice(&packet[24..26]);
        assert_eq!(
            checksum(&[&pseudo, &packet[20..]]),
            0,
            "the UDP checksum must verify, or the exit's kernel drops the request"
        );
    }

    #[test]
    fn anything_but_unfragmented_or_first_fragment_ipv4_udp_is_not_parsed() {
        let packet = build_udp4(SRC, DST, b"x");
        let mut tcp = packet.clone();
        tcp[9] = 6;
        let mut later_fragment = packet.clone();
        later_fragment[7] = 1;
        let mut v6 = packet.clone();
        v6[0] = 0x60;
        for (what, p) in [
            ("tcp", tcp),
            ("later fragment", later_fragment),
            ("ipv6", v6),
            ("truncated", packet[..25].to_vec()),
            ("empty", Vec::new()),
        ] {
            assert!(parse_udp4(&p).is_none(), "{what} must not parse as UDP");
        }
    }

    #[test]
    fn a_payload_is_bounded_by_the_shorter_of_the_ip_and_udp_lengths() {
        let mut packet = build_udp4(SRC, DST, b"0123456789");
        // A UDP length claiming more than the IP packet holds.
        packet[24..26].copy_from_slice(&200u16.to_be_bytes());
        let udp = parse_udp4(&packet).expect("still UDP");
        assert_eq!(udp.payload().end, packet.len());
    }
}
