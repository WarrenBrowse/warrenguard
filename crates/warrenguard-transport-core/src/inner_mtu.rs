//! Inner-packet MTU adaptation for reduced-MTU underlay paths.
//!
//! When the QUIC path MTU cannot carry a full-size inner packet inside one
//! datagram (underlay path MTU below ~1350: train/satellite/cellular
//! backhauls, nested tunnels), the datapath silently black-holes full-MSS
//! traffic while small packets pass: the tunnel looks Connected yet no page
//! loads. Two pure remedies, shared by the client
//! pumps and the exit:
//!
//! - [`clamp_syn_mss`]: rewrite the TCP MSS option of SYN/SYN-ACK packets
//!   crossing the tunnel-to-TUN boundary so end-to-end TCP never emits a
//!   segment larger than the live datagram budget. Deterministic, works even
//!   where ICMP is filtered; a no-op whenever the budget already fits the
//!   default inner MTU.
//! - [`build_frag_needed`]: synthesize ICMPv4 Fragmentation-Needed / ICMPv6
//!   Packet-Too-Big toward the sender of a dropped too-large packet, so
//!   non-TCP flows (inner QUIC, UDP) converge via classic PMTUD.
//! - [`split_tcp_segment`]: cut a TCP segment that no longer fits into
//!   segments that do, for a budget that dropped under an established
//!   connection, where the MSS clamp came too late and the sender's PMTUD
//!   cannot be relied on.
//!
//! Both operate on raw inner IP packets and know nothing about QUIC or the
//! multihop envelope: callers derive `max_inner` from their own live
//! transmit budget (`max_datagram_size()` minus wire-frame overhead).

const IPV4_MIN_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const TCP_MIN_HEADER: usize = 20;
/// Lowest MSS we will ever clamp DOWN to: clamping below the classic IPv4
/// minimum-reassembly-derived floor would hurt flows that a tunnel this
/// narrow cannot carry anyway.
const MSS_FLOOR: u16 = 536;
/// IPv6 next-header value of ICMPv6, which the pseudo-header checksum covers.
const ICMPV6_NEXT_HEADER: u8 = 58;

/// Largest TCP payload per segment that fits a `max_inner`-sized IP packet
/// (IP header + TCP header subtracted; the sender's own TCP options are
/// accounted for by its stack, which shrinks the payload accordingly).
#[must_use]
pub fn effective_mss(max_inner: u16, v6: bool) -> u16 {
    let hdrs = if v6 { 60 } else { 40 };
    max_inner.saturating_sub(hdrs).max(MSS_FLOOR)
}

/// RFC 1624 equation 3 incremental internet-checksum update for one 16-bit
/// word: `ck` covers `old`, return the checksum covering `new` instead.
///
/// Equation 3 rather than RFC 1141's, which yields -0 (0xFFFF) where the
/// correct answer is +0: a UDP checksum of 0xFFFF is legal but 0x0000 means
/// "no checksum", so the two are not interchangeable.
#[must_use]
pub fn incremental_checksum_update(ck: u16, old: u16, new: u16) -> u16 {
    let mut sum = u32::from(!ck) + u32::from(!old) + u32::from(new);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Ones-complement internet checksum (RFC 1071) over `data`, padded with a
/// zero byte when the length is odd.
///
/// `seed` carries any prefix already accumulated, unfolded: a pseudo-header
/// sum such as [`icmpv6_pseudo_sum`], or 0 for a bare buffer.
///
/// # Panics
///
/// Contracted for one IP packet at a time: `data` no longer than 65535 bytes,
/// with a `seed` produced by [`icmpv6_pseudo_sum`] under its own bound. The
/// 16-bit words accumulate in a `u32` folded once at the end, which covers
/// that domain with room to spare and overflows past roughly 128 KB of data:
/// a debug build panics there, a release build wraps and returns a wrong
/// checksum. Fold in chunks if you need to checksum more than one packet.
#[must_use]
pub fn internet_checksum(seed: u32, data: &[u8]) -> u16 {
    let mut sum = seed;
    let mut chunks = data.chunks_exact(2);
    for w in &mut chunks {
        sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    if let [last] = chunks.remainder() {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Unfolded ones-complement sum of the IPv6 pseudo-header (RFC 8200 section
/// 8.1) for an ICMPv6 message of `icmp_len` bytes: the two addresses, the
/// upper-layer length and next header 58. Feed it to [`internet_checksum`]
/// as the seed, with the ICMPv6 message as the data.
///
/// The 32-bit length occupies two 16-bit words of the pseudo-header; adding
/// it whole is equivalent because [`internet_checksum`] folds the carries.
///
/// # Panics
///
/// Contracted for an RFC 8200 upper-layer length, so `icmp_len` at most
/// 0xFFFF for a non-jumbogram. The addresses contribute at most 0x000F_FFF0
/// to the unfolded `u32`, so a length within a few words of `u32::MAX`
/// overflows it: a debug build panics there, a release build wraps and yields
/// a wrong seed.
#[must_use]
pub fn icmpv6_pseudo_sum(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, icmp_len: u32) -> u32 {
    let mut sum: u32 = 0;
    for w in src
        .octets()
        .chunks_exact(2)
        .chain(dst.octets().chunks_exact(2))
    {
        sum += u32::from(u16::from_be_bytes([w[0], w[1]]));
    }
    sum + icmp_len + u32::from(ICMPV6_NEXT_HEADER)
}

/// Locates the TCP header offset of a SYN-flagged, non-fragmented inner
/// packet. Returns `(tcp_offset, is_v6)`.
fn syn_tcp_offset(pkt: &[u8]) -> Option<(usize, bool)> {
    let first = *pkt.first()?;
    match first >> 4 {
        4 => {
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < IPV4_MIN_HEADER || pkt.len() < ihl + TCP_MIN_HEADER {
                return None;
            }
            if pkt[9] != 6 {
                return None;
            }
            // Fragment offset != 0: not the fragment carrying the header.
            if u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff != 0 {
                return None;
            }
            Some((ihl, false))
        }
        6 => {
            if pkt.len() < IPV6_HEADER + TCP_MIN_HEADER {
                return None;
            }
            // Extension-header chains are not walked: a SYN with extension
            // headers is vanishingly rare and skipping it is a safe no-op.
            if pkt[6] != 6 {
                return None;
            }
            Some((IPV6_HEADER, true))
        }
        _ => None,
    }
}

/// Cheap SYN-flag pre-filter so pumps only pay the live-budget lookup for
/// the rare packets [`clamp_syn_mss`] could actually rewrite.
#[must_use]
pub fn is_tcp_syn(pkt: &[u8]) -> bool {
    syn_tcp_offset(pkt)
        .is_some_and(|(tcp, _)| pkt.get(tcp + 13).is_some_and(|flags| flags & 0x02 != 0))
}

/// Clamps the TCP MSS option of an inner SYN/SYN-ACK packet to what fits a
/// `max_inner`-sized packet. Returns `Some((old_mss, new_mss))` when the
/// packet was rewritten (TCP checksum updated in place); `None` for
/// non-TCP, non-SYN, fragmented, malformed, or already-fitting packets.
///
/// Call this at the tunnel-to-TUN boundary with the local transmit budget:
/// the MSS option announces what its sender can *receive*, i.e. it governs
/// the segments that will later cross this node's own transmit direction.
#[must_use]
pub fn clamp_syn_mss(pkt: &mut [u8], max_inner: u16) -> Option<(u16, u16)> {
    let (tcp, v6) = syn_tcp_offset(pkt)?;
    if pkt[tcp + 13] & 0x02 == 0 {
        return None;
    }
    let doff = usize::from(pkt[tcp + 12] >> 4) * 4;
    if doff < TCP_MIN_HEADER || pkt.len() < tcp + doff {
        return None;
    }
    let max_mss = effective_mss(max_inner, v6);
    let mut i = tcp + TCP_MIN_HEADER;
    let end = tcp + doff;
    while i < end {
        match pkt[i] {
            0 => return None,
            1 => i += 1,
            kind => {
                if i + 1 >= end {
                    return None;
                }
                let optlen = usize::from(pkt[i + 1]);
                if optlen < 2 || i + optlen > end {
                    return None;
                }
                if kind == 2 && optlen == 4 {
                    let old = u16::from_be_bytes([pkt[i + 2], pkt[i + 3]]);
                    if old <= max_mss {
                        return None;
                    }
                    pkt[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
                    let ck_at = tcp + 16;
                    let old_ck = u16::from_be_bytes([pkt[ck_at], pkt[ck_at + 1]]);
                    let new_ck = incremental_checksum_update(old_ck, old, max_mss);
                    pkt[ck_at..ck_at + 2].copy_from_slice(&new_ck.to_be_bytes());
                    return Some((old, max_mss));
                }
                i += optlen;
            }
        }
    }
    None
}

/// Asymmetry allowance for MSS options crossing the client UPLINK leg: their
/// beneficiary segments will cross the EXIT's transmit budget, which the
/// client cannot read. The local budget is a same-path proxy; the margin
/// absorbs the exit converging a little lower (its own DPLPMTUD, its own
/// frame overhead). On paths that fit the default inner MTU the clamped
/// value stays above the default MSS, so this costs nothing there.
pub const PROXY_BUDGET_MARGIN: u16 = 48;

/// Clamps an UPLINK-crossing SYN/SYN-ACK's MSS to `budget` minus
/// [`PROXY_BUDGET_MARGIN`]. The one home for the client uplink-leg clamp
/// policy: every client pump (engine supervised pump, userland TUN pump)
/// calls this so a budget fix lands once.
#[must_use]
pub fn clamp_uplink_syn(pkt: &mut [u8], budget: u16) -> Option<(u16, u16)> {
    clamp_syn_mss(pkt, budget.saturating_sub(PROXY_BUDGET_MARGIN))
}

/// Clamps a DOWNLINK-crossing SYN/SYN-ACK's MSS to `budget` EXACTLY: the
/// option governs segments that later cross this node's OWN transmit
/// budget, which is known precisely, so no asymmetry margin applies.
#[must_use]
pub fn clamp_downlink_syn(pkt: &mut [u8], budget: u16) -> Option<(u16, u16)> {
    clamp_syn_mss(pkt, budget)
}

/// Smallest inner MTU on which an inner QUIC connection can still be
/// ESTABLISHED, as opposed to merely being slow.
///
/// RFC 9000 § 14.1 requires a client to pad every Initial-carrying datagram to
/// at least 1200 bytes, and forbids shrinking below it; an inner IPv4 + UDP
/// header adds 28. Under this threshold an inner QUIC client therefore has no
/// legal way to obey a smaller next-hop MTU, so neither the MSS clamp (TCP
/// only) nor [`uplink_frag_needed`] can rescue it: every handshake attempt is
/// dropped and HTTP/3 is not degraded, it is impossible, while TCP keeps
/// flowing and makes the tunnel look merely slow.
///
/// This is a threshold to route AROUND while any path can do better, never a
/// hard refusal: [`CARRIER_MAX_INNER_MTU`] sits below it on purpose, so a
/// session that has fallen back to the TLS-over-TCP carrier is legitimately
/// under it on every leg and must keep carrying TCP rather than be torn down.
pub const QUIC_SAFE_INNER_MTU: usize = 1228;

/// The floor is exactly RFC 9000's mandatory Initial padding plus an inner
/// IPv4 + UDP header. Enforced by the compiler because it is arithmetic on
/// constants: a runtime test of it would be optimised away.
const _: () = assert!(QUIC_SAFE_INNER_MTU == 1200 + 20 + 8);

/// Inner-IP MTU ceiling for a session riding the TLS-over-TCP fallback carrier.
///
/// The carrier delivers datagrams whole, but quinn's DPLPMTUD is OFF on it (the
/// carrier socket reports `may_fragment`, so quinn keeps `allow_mtud = false`).
/// A carrier connection's path MTU therefore stays pinned at the native initial
/// MTU (~1280) and its `max_datagram_size` over-reports what one sealed frame
/// can traverse the carrier end to end: a client whose uplink seals a full-size
/// (1280-MTU) inner packet emits a frame larger than the carrier's real datagram
/// budget, which is then dropped, black-holing exactly the users the carrier is
/// meant to help. The native UDP path instead grows its MTU above 1280 via
/// DPLPMTUD, so it is unaffected.
///
/// Feeding this bench-validated inner MTU (inner MTU 1100 traverses the carrier;
/// 1200+ black-holes) into the existing MSS-clamp / synthetic-PTB machinery
/// makes the carrier self-report its reduced inner MTU like a nested/low-PMTU
/// path: inner TCP is clamped (SYN/SYN-ACK) and non-TCP flows converge via PTB,
/// so full-size uplink segments fit the carrier frame instead of black-holing.
pub const CARRIER_MAX_INNER_MTU: usize = 1100;

/// Load-bearing for the bond's quarantine rule, which drops a leg under
/// [`QUIC_SAFE_INNER_MTU`] only when a HEALTHIER leg exists: a carrier session
/// is under the floor on every leg at once, so it keeps all of them and
/// carries TCP instead of being routed to nothing. Raising the carrier cap
/// above the floor would silently change that policy, so the compiler holds
/// the relationship.
const _: () = assert!(CARRIER_MAX_INNER_MTU < QUIC_SAFE_INNER_MTU);

/// Caps an inner-MTU budget at [`CARRIER_MAX_INNER_MTU`] when the session rides
/// the TLS-over-TCP carrier, else returns it unchanged.
///
/// The one home for the carrier inner-MTU policy: budget accessors wrap their
/// live value in this so a fix lands once. The `over_carrier == false` arm is
/// the identity function, so wiring this into the native UDP datapath's budget
/// is byte-identical to not calling it at all: the carrier cap can never regress
/// the native path.
#[must_use]
pub fn carrier_capped_inner_mtu(inner_mtu: usize, over_carrier: bool) -> usize {
    if over_carrier {
        inner_mtu.min(CARRIER_MAX_INNER_MTU)
    } else {
        inner_mtu
    }
}

/// [`build_frag_needed`] preconfigured for the client uplink: the reflected
/// ICMP error is sourced from the tunnel gateway
/// ([`warrenguard_config::TUNNEL_GATEWAY_IP`] / `_IPV6`) and carries the
/// live transmit `budget` as the next-hop MTU. The one home for the
/// client-side PTB reflection policy.
#[must_use]
pub fn uplink_frag_needed(dropped: &[u8], budget: u16) -> Option<Vec<u8>> {
    build_frag_needed(
        dropped,
        budget,
        warrenguard_config::TUNNEL_GATEWAY_IP,
        warrenguard_config::TUNNEL_GATEWAY_IPV6,
    )
}

/// [`build_frag_needed`] preconfigured for the exit downlink: the reflected
/// ICMP error is sourced from the address the dropped packet was going to,
/// the client's tunnel address, and carries the live transmit `budget` as the
/// next-hop MTU. Returns `None` as [`build_frag_needed`] does, and for a
/// packet whose destination is not a unicast address.
///
/// The exit writes the reflection into its TUN for the kernel to forward to
/// the origin server, and the tunnel gateway is the exit's own address on
/// that device: Linux drops an IPv4 packet that arrives on a device from an
/// address the host owns (a "martian source"), so a gateway-sourced
/// reflection never left an exit. The address the packet was going to is a
/// peer on the device.
#[must_use]
pub fn downlink_frag_needed(dropped: &[u8], budget: u16) -> Option<Vec<u8>> {
    use std::net::{Ipv4Addr, Ipv6Addr};
    match dropped.first().map(|b| b >> 4) {
        Some(4) => {
            let dst = Ipv4Addr::from(<[u8; 4]>::try_from(dropped.get(16..20)?).ok()?);
            if dst.is_multicast() || dst.is_broadcast() || dst.is_unspecified() || dst.is_loopback()
            {
                return None;
            }
            build_frag_needed(dropped, budget, dst, Ipv6Addr::UNSPECIFIED)
        }
        Some(6) => {
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(dropped.get(24..40)?).ok()?);
            if dst.is_multicast() || dst.is_unspecified() || dst.is_loopback() {
                return None;
            }
            build_frag_needed(dropped, budget, Ipv4Addr::UNSPECIFIED, dst)
        }
        _ => None,
    }
}

/// TCP flags that belong to the end of a segment's payload (FIN, PSH): a split
/// keeps them on its last piece only.
const TCP_FLAGS_LAST_ONLY: u8 = 0x01 | 0x08;
/// TCP flag that marks the first segment sent after a window reduction
/// (CWR, RFC 3168): a split keeps it on its first piece only.
const TCP_FLAG_FIRST_ONLY: u8 = 0x80;
/// TCP flags whose segment is never split (SYN, RST, URG): a SYN is clamped
/// instead, and the other two carry meaning tied to one exact segment.
const TCP_FLAGS_NEVER_SPLIT: u8 = 0x02 | 0x04 | 0x20;

/// Cuts a TCP segment longer than `budget` into consecutive segments of at
/// most `budget` bytes that carry the same payload, so a downlink whose
/// budget dropped under an established connection still delivers it.
///
/// The MSS clamp only acts at a connection's handshake. When the budget falls
/// later (a black-hole verdict sets the QUIC path MTU to its floor), every
/// full-size segment of an established flow is over it, and the
/// fragmentation-needed answer to its sender is a hint the sender may not act
/// on: Linux TCP drops an IPv6 Packet Too Big under 1280 (`tcp_v6_err`), and
/// an anycast front end may never route the ICMP to the server holding the
/// socket. The sender then retransmits the same size on its backoff until the
/// QUIC MTU search raises the budget again, seconds later. Each piece copies
/// the IP and TCP headers (options included) and moves the sequence number;
/// FIN and PSH stay on the last piece, CWR on the first, and the IP length,
/// IPv4 header checksum and TCP checksum are recomputed.
///
/// `None` when the packet fits, or is not a segment this may cut: anything but
/// TCP directly behind the IP header (an IPv6 extension header included), an
/// IPv4 datagram without the don't-fragment flag or that is a fragment, a SYN,
/// RST or URG segment, a segment without payload, a truncated or inconsistent
/// header, or a budget that leaves no room for payload after the headers.
#[must_use]
pub fn split_tcp_segment(pkt: &[u8], budget: u16) -> Option<Vec<Vec<u8>>> {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let budget = usize::from(budget);
    if pkt.len() <= budget {
        return None;
    }
    let (ip_len, src, dst) = match pkt.first()? >> 4 {
        4 => {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            let header = pkt.get(..ihl).filter(|h| h.len() >= IPV4_MIN_HEADER)?;
            let total = usize::from(u16::from_be_bytes([header[2], header[3]]));
            // Exactly DF: MF clear and offset zero, a whole datagram the
            // sender forbade fragmenting, so its identification may repeat
            // across the pieces (RFC 6864 section 4.1).
            let df_only = u16::from_be_bytes([header[6], header[7]]) == 0x4000;
            if total != pkt.len() || header[9] != 6 || !df_only {
                return None;
            }
            let src: [u8; 4] = header[12..16].try_into().ok()?;
            let dst: [u8; 4] = header[16..20].try_into().ok()?;
            (
                ihl,
                IpAddr::V4(Ipv4Addr::from(src)),
                IpAddr::V4(Ipv4Addr::from(dst)),
            )
        }
        6 => {
            let header = pkt.get(..IPV6_HEADER)?;
            let payload = usize::from(u16::from_be_bytes([header[4], header[5]]));
            if IPV6_HEADER + payload != pkt.len() || header[6] != 6 {
                return None;
            }
            let src: [u8; 16] = header[8..24].try_into().ok()?;
            let dst: [u8; 16] = header[24..40].try_into().ok()?;
            (
                IPV6_HEADER,
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
            )
        }
        _ => return None,
    };
    let tcp = &pkt[ip_len..];
    let tcp_len = usize::from(*tcp.get(12)? >> 4) * 4;
    if tcp_len < TCP_MIN_HEADER || tcp.len() <= tcp_len {
        return None;
    }
    let flags = tcp[13];
    if flags & TCP_FLAGS_NEVER_SPLIT != 0 {
        return None;
    }
    let headers = ip_len + tcp_len;
    let room = budget.checked_sub(headers).filter(|r| *r > 0)?;
    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let payload = &pkt[headers..];
    let count = payload.len().div_ceil(room);
    let mut pieces = Vec::with_capacity(count);
    for (i, chunk) in payload.chunks(room).enumerate() {
        let mut piece = Vec::with_capacity(headers + chunk.len());
        piece.extend_from_slice(&pkt[..headers]);
        piece.extend_from_slice(chunk);
        let len = piece.len();
        let segment_len = len - ip_len;
        // Every length fits u16: a piece is shorter than the original packet,
        // whose own length field bounded it.
        if ip_len == IPV6_HEADER {
            piece[4..6].copy_from_slice(&(segment_len as u16).to_be_bytes());
        } else {
            piece[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            piece[10..12].fill(0);
            let ck = internet_checksum(0, &piece[..ip_len]);
            piece[10..12].copy_from_slice(&ck.to_be_bytes());
        }
        let t = ip_len;
        // The offset is below the payload length, itself below 65536.
        let offset = (i * room) as u32;
        piece[t + 4..t + 8].copy_from_slice(&seq.wrapping_add(offset).to_be_bytes());
        let mut piece_flags = flags;
        if i + 1 < count {
            piece_flags &= !TCP_FLAGS_LAST_ONLY;
        }
        if i > 0 {
            piece_flags &= !TCP_FLAG_FIRST_ONLY;
        }
        piece[t + 13] = piece_flags;
        piece[t + 16..t + 18].fill(0);
        let seed = l4_pseudo_sum(src, dst, 6, segment_len as u32);
        let ck = internet_checksum(seed, &piece[t..]);
        piece[t + 16..t + 18].copy_from_slice(&ck.to_be_bytes());
        pieces.push(piece);
    }
    Some(pieces)
}

/// True when the packet carries no transport header to quote: a fragment
/// other than the first, or an IPv6 header chain that cannot be walked to its
/// end. No ICMP error may be generated about one (RFC 1122 section 3.2.2),
/// and on the exit it matters beyond the RFC: conntrack cannot relate such an
/// error to any connection, so the masquerade leaves it alone and it would
/// leave the uplink from the client's tunnel address.
fn quotes_no_transport_header(pkt: &[u8]) -> bool {
    const HOP_BY_HOP: u8 = 0;
    const ROUTING: u8 = 43;
    const FRAGMENT: u8 = 44;
    const AUTHENTICATION: u8 = 51;
    const DESTINATION: u8 = 60;
    match pkt.first().map(|b| b >> 4) {
        Some(4) => pkt
            .get(6..8)
            .is_none_or(|f| u16::from_be_bytes([f[0], f[1]]) & 0x1fff != 0),
        Some(6) => {
            let mut next = match pkt.get(6) {
                Some(&next) => next,
                None => return true,
            };
            let mut at = IPV6_HEADER;
            // A real chain holds a handful of headers; a longer one is refused.
            for _ in 0..8 {
                let Some(header) = pkt.get(at..at + 4) else {
                    return matches!(
                        next,
                        HOP_BY_HOP | ROUTING | FRAGMENT | AUTHENTICATION | DESTINATION
                    );
                };
                let len = match next {
                    HOP_BY_HOP | ROUTING | DESTINATION => (usize::from(header[1]) + 1) * 8,
                    AUTHENTICATION => (usize::from(header[1]) + 2) * 4,
                    FRAGMENT => {
                        return u16::from_be_bytes([header[2], header[3]]) >> 3 != 0;
                    }
                    _ => return false,
                };
                next = header[0];
                at += len;
            }
            true
        }
        _ => false,
    }
}

/// True when the packet is an ICMP/ICMPv6 *error* message, about which no
/// further ICMP error may be generated (RFC 1122 / RFC 4443 loop guard).
pub(crate) fn is_icmp_error(pkt: &[u8]) -> bool {
    match pkt.first().map(|b| b >> 4) {
        Some(4) => {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            // A header shorter than the minimum would put the protocol byte
            // (offset 9) past the buffer or inside the payload.
            ihl >= 20 && pkt.len() > ihl && pkt[9] == 1 && matches!(pkt[ihl], 3 | 4 | 5 | 11 | 12)
        }
        Some(6) if pkt.len() > IPV6_HEADER => pkt[6] == 58 && pkt[IPV6_HEADER] < 128,
        _ => false,
    }
}

/// Synthesizes the ICMP "packet too big" reply for a dropped too-large
/// inner packet: ICMPv4 type 3 code 4 (Fragmentation Needed) or ICMPv6
/// type 2 (Packet Too Big), destination = the dropped packet's source,
/// source = the tunnel gateway for that family, next-hop MTU =
/// `effective_mtu`. Returns `None` for non-IP input, ICMP errors (loop
/// guard), or non-unicast senders.
///
/// The caller writes the result into its TUN: on the client the local
/// stack lowers its per-destination PMTU; on the exit the packet traverses
/// the kernel forward+NAT path (conntrack marks it `related` and rewrites
/// the embedded quote) toward the origin server, which is why the exit
/// goes through [`downlink_frag_needed`] and never sources it from an
/// address of its own.
#[must_use]
pub fn build_frag_needed(
    dropped: &[u8],
    effective_mtu: u16,
    gw_v4: std::net::Ipv4Addr,
    gw_v6: std::net::Ipv6Addr,
) -> Option<Vec<u8>> {
    let mtu = effective_mtu.to_be_bytes();
    build_icmp_error(
        dropped,
        (3, 4),
        (2, 0),
        [0, 0, mtu[0], mtu[1]],
        gw_v4,
        gw_v6,
    )
}

/// An ICMP error about `dropped`, sent from the tunnel gateway of its family
/// to its source: `v4` or `v6` names the (type, code) and `rest` fills the
/// four header bytes after the checksum. Returns `None` for non-IP input, an
/// ICMP error (loop guard) or a non-unicast sender.
pub(crate) fn build_icmp_error(
    dropped: &[u8],
    v4: (u8, u8),
    v6: (u8, u8),
    rest: [u8; 4],
    gw_v4: std::net::Ipv4Addr,
    gw_v6: std::net::Ipv6Addr,
) -> Option<Vec<u8>> {
    if is_icmp_error(dropped) || quotes_no_transport_header(dropped) {
        return None;
    }
    match dropped.first().map(|b| b >> 4) {
        Some(4) => {
            let ihl = usize::from(dropped[0] & 0x0f) * 4;
            if ihl < IPV4_MIN_HEADER || dropped.len() < ihl {
                return None;
            }
            let src: [u8; 4] = dropped[12..16].try_into().ok()?;
            let src_ip = std::net::Ipv4Addr::from(src);
            if src_ip.is_multicast()
                || src_ip.is_broadcast()
                || src_ip.is_unspecified()
                || src_ip.is_loopback()
            {
                return None;
            }
            // RFC 1191: quote the IP header + first 8 bytes of L4.
            let quote_len = (ihl + 8).min(dropped.len());
            let total = IPV4_MIN_HEADER + 8 + quote_len;
            let mut pkt = vec![0u8; total];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 1;
            pkt[12..16].copy_from_slice(&gw_v4.octets());
            pkt[16..20].copy_from_slice(&src);
            let ip_ck = internet_checksum(0, &pkt[..IPV4_MIN_HEADER]);
            pkt[10..12].copy_from_slice(&ip_ck.to_be_bytes());
            let icmp = IPV4_MIN_HEADER;
            pkt[icmp] = v4.0;
            pkt[icmp + 1] = v4.1;
            pkt[icmp + 4..icmp + 8].copy_from_slice(&rest);
            pkt[icmp + 8..icmp + 8 + quote_len].copy_from_slice(&dropped[..quote_len]);
            let icmp_ck = internet_checksum(0, &pkt[icmp..]);
            pkt[icmp + 2..icmp + 4].copy_from_slice(&icmp_ck.to_be_bytes());
            Some(pkt)
        }
        Some(6) => {
            if dropped.len() < IPV6_HEADER {
                return None;
            }
            let src: [u8; 16] = dropped[8..24].try_into().ok()?;
            let src_ip = std::net::Ipv6Addr::from(src);
            if src_ip.is_multicast() || src_ip.is_unspecified() || src_ip.is_loopback() {
                return None;
            }
            // RFC 4443: quote as much of the packet as fits in 1280 bytes.
            let quote_len = dropped.len().min(1280 - IPV6_HEADER - 8);
            let icmp_len = 8 + quote_len;
            let total = IPV6_HEADER + icmp_len;
            let mut pkt = vec![0u8; total];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            pkt[6] = 58;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&gw_v6.octets());
            pkt[24..40].copy_from_slice(&src);
            let icmp = IPV6_HEADER;
            pkt[icmp] = v6.0;
            pkt[icmp + 1] = v6.1;
            pkt[icmp + 4..icmp + 8].copy_from_slice(&rest);
            pkt[icmp + 8..icmp + 8 + quote_len].copy_from_slice(&dropped[..quote_len]);
            let seed = icmpv6_pseudo_sum(gw_v6, src_ip, icmp_len as u32);
            let icmp_ck = internet_checksum(seed, &pkt[icmp..]);
            pkt[icmp + 2..icmp + 4].copy_from_slice(&icmp_ck.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// Unfolded ones-complement sum of the pseudo-header an upper-layer checksum
/// covers, for either family: both addresses, the protocol and the length.
/// The IPv4 (RFC 9293) and IPv6 (RFC 8200) layouts differ only in field
/// widths, which the folding in [`internet_checksum`] makes irrelevant.
pub(crate) fn l4_pseudo_sum(
    src: std::net::IpAddr,
    dst: std::net::IpAddr,
    proto: u8,
    len: u32,
) -> u32 {
    fn words(ip: std::net::IpAddr) -> u32 {
        let octets = match ip {
            std::net::IpAddr::V4(a) => a.octets().to_vec(),
            std::net::IpAddr::V6(a) => a.octets().to_vec(),
        };
        octets
            .chunks_exact(2)
            .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
            .sum()
    }
    words(src) + words(dst) + u32::from(proto) + len
}

/// What this pump told the local stack about the path MTU, so it can take it
/// back once the tunnel carries more again.
///
/// A fragmentation-needed reflected into the TUN is cached by the inner
/// kernel for its own lifetime (Linux: ten minutes, `ip_rt_mtu_expires`), and
/// an ICMP can only lower a cached path MTU, never raise it. After a transient
/// black-hole verdict the tunnel recovers within seconds, but a socket that
/// keeps the don't-fragment flag on (`IP_PMTUDISC_DO`) then fails a send above
/// the reflected value with `EMSGSIZE` for the rest of those ten minutes. The
/// pump records the smallest value it reflected, and once the live budget is
/// back above it, [`Self::due`] says the cached exceptions should be dropped.
#[derive(Debug, Default, Clone)]
pub struct ReflectedPmtu {
    reflected: Option<usize>,
    last_flush: Option<std::time::Instant>,
}

impl ReflectedPmtu {
    /// Shortest spacing between two flushes: a flush drops every learned path
    /// MTU of the host, so a budget that flaps around the reflected value
    /// must not turn into a flush per packet.
    pub const MIN_FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

    /// Records that a fragmentation-needed naming `budget` was written into
    /// the TUN.
    pub fn note_reflected(&mut self, budget: usize) {
        self.reflected = Some(self.reflected.map_or(budget, |r| r.min(budget)));
    }

    /// Whether anything reflected still waits to be taken back. Cheap: the
    /// pump checks it on every packet before reading the live budget.
    #[must_use]
    pub fn pending(&self) -> bool {
        self.reflected.is_some()
    }

    /// Whether the kernel's cached path MTUs should be flushed now, given the
    /// tunnel's live `budget`. Returns true once per recovery, and clears the
    /// record when it does.
    pub fn due(&mut self, budget: usize, now: std::time::Instant) -> bool {
        let Some(reflected) = self.reflected else {
            return false;
        };
        if budget <= reflected {
            return false;
        }
        if self
            .last_flush
            .is_some_and(|at| now.saturating_duration_since(at) < Self::MIN_FLUSH_INTERVAL)
        {
            return false;
        }
        self.reflected = None;
        self.last_flush = Some(now);
        true
    }
}

#[cfg(test)]
mod tests {
    mod reflected_pmtu {
        use super::super::ReflectedPmtu;
        use std::time::{Duration, Instant};

        #[test]
        fn nothing_reflected_means_nothing_to_take_back() {
            let mut r = ReflectedPmtu::default();
            assert!(!r.pending());
            assert!(!r.due(1_400, Instant::now()));
        }

        #[test]
        fn a_budget_back_above_the_reflected_value_asks_for_one_flush() {
            let mut r = ReflectedPmtu::default();
            let now = Instant::now();
            r.note_reflected(1_076);
            assert!(r.pending());
            assert!(!r.due(1_076, now), "still at the reflected value");
            assert!(r.due(1_366, now), "the tunnel carries more again");
            assert!(!r.pending(), "taken back once");
            assert!(!r.due(1_366, now));
        }

        #[test]
        fn the_smallest_reflected_value_is_the_one_to_beat() {
            let mut r = ReflectedPmtu::default();
            let now = Instant::now();
            r.note_reflected(1_200);
            r.note_reflected(1_076);
            r.note_reflected(1_150);
            assert!(
                r.due(1_100, now),
                "above 1076, the smallest the kernel was told"
            );
        }

        #[test]
        fn flushes_are_spaced_by_the_minimum_interval() {
            let mut r = ReflectedPmtu::default();
            let now = Instant::now();
            r.note_reflected(1_076);
            assert!(r.due(1_366, now));
            r.note_reflected(1_076);
            assert!(
                !r.due(1_366, now + Duration::from_secs(1)),
                "a flap right after"
            );
            assert!(r.pending(), "kept for later");
            assert!(r.due(1_366, now + ReflectedPmtu::MIN_FLUSH_INTERVAL));
        }
    }

    /// A truncated IPv4 buffer whose header length field is too small to
    /// reach the protocol byte is not an ICMP error, and never panics.
    #[test]
    fn a_truncated_ipv4_header_is_not_an_icmp_error() {
        for len in 1..20 {
            let mut pkt = vec![0u8; len];
            pkt[0] = 0x40; // version 4, IHL 0
            assert!(!is_icmp_error(&pkt), "len {len}");
            pkt[0] = 0x41; // version 4, IHL 1 (4 bytes)
            assert!(!is_icmp_error(&pkt), "len {len}");
        }
    }

    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const GW4: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
    const GW6: Ipv6Addr = Ipv6Addr::new(0xfdcc, 0xf, 0x1, 0, 0, 0, 0, 1);

    /// Full TCP checksum over the v4 pseudo-header + segment; a valid
    /// packet sums to zero when its stored checksum is included.
    fn tcp_v4_checksum_residual(pkt: &[u8]) -> u16 {
        let ihl = usize::from(pkt[0] & 0x0f) * 4;
        let seg = &pkt[ihl..];
        let mut seed: u32 = 0;
        for w in pkt[12..20].chunks_exact(2) {
            seed += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
        seed += 6;
        seed += seg.len() as u32;
        internet_checksum(seed, seg)
    }

    fn tcp_v6_checksum_residual(pkt: &[u8]) -> u16 {
        let seg = &pkt[40..];
        let mut seed: u32 = 0;
        for w in pkt[8..40].chunks_exact(2) {
            seed += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
        seed += 6;
        seed += seg.len() as u32;
        internet_checksum(seed, seg)
    }

    /// Builds a valid IPv4 TCP SYN with the given TCP options (MSS etc.),
    /// with correct IP and TCP checksums.
    fn v4_syn(options: &[u8], flags: u8) -> Vec<u8> {
        assert!(options.len() % 4 == 0);
        let doff = TCP_MIN_HEADER + options.len();
        let total = IPV4_MIN_HEADER + doff;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        // DF, as Linux TCP sets it.
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[93, 184, 216, 34]);
        pkt[16..20].copy_from_slice(&[10, 66, 0, 139]);
        let ck = internet_checksum(0, &pkt[..IPV4_MIN_HEADER]);
        pkt[10..12].copy_from_slice(&ck.to_be_bytes());
        let t = IPV4_MIN_HEADER;
        pkt[t..t + 2].copy_from_slice(&443u16.to_be_bytes());
        pkt[t + 2..t + 4].copy_from_slice(&51000u16.to_be_bytes());
        pkt[t + 12] = ((doff / 4) as u8) << 4;
        pkt[t + 13] = flags;
        pkt[t + 14..t + 16].copy_from_slice(&65535u16.to_be_bytes());
        pkt[t + 20..t + 20 + options.len()].copy_from_slice(options);
        let residual = tcp_v4_checksum_residual(&pkt);
        pkt[t + 16..t + 18].copy_from_slice(&residual.to_be_bytes());
        assert_eq!(
            tcp_v4_checksum_residual(&pkt),
            0,
            "test packet must be valid"
        );
        pkt
    }

    fn v6_syn(options: &[u8], flags: u8) -> Vec<u8> {
        assert!(options.len() % 4 == 0);
        let doff = TCP_MIN_HEADER + options.len();
        let total = IPV6_HEADER + doff;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(doff as u16).to_be_bytes());
        pkt[6] = 6;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1).octets());
        pkt[24..40].copy_from_slice(&GW6.octets());
        let t = IPV6_HEADER;
        pkt[t + 12] = ((doff / 4) as u8) << 4;
        pkt[t + 13] = flags;
        pkt[t + 20..t + 20 + options.len()].copy_from_slice(options);
        let residual = tcp_v6_checksum_residual(&pkt);
        pkt[t + 16..t + 18].copy_from_slice(&residual.to_be_bytes());
        assert_eq!(
            tcp_v6_checksum_residual(&pkt),
            0,
            "test packet must be valid"
        );
        pkt
    }

    /// A valid established TCP data segment from a server to a client, with
    /// a timestamp option (as Linux sends) and `payload` bytes counting up.
    fn data_segment(v6: bool, payload: usize, flags: u8) -> Vec<u8> {
        const TS_OPTION: [u8; 12] = [1, 1, 8, 10, 0, 0, 0, 7, 0, 0, 0, 9];
        let ip = if v6 { IPV6_HEADER } else { IPV4_MIN_HEADER };
        let doff = TCP_MIN_HEADER + TS_OPTION.len();
        let total = ip + doff + payload;
        let mut pkt = vec![0u8; total];
        if v6 {
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&((total - ip) as u16).to_be_bytes());
            pkt[6] = 6;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 1).octets());
            pkt[24..40].copy_from_slice(&GW6.octets());
        } else {
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
            pkt[6] = 0x40;
            pkt[8] = 64;
            pkt[9] = 6;
            pkt[12..16].copy_from_slice(&[93, 184, 216, 34]);
            pkt[16..20].copy_from_slice(&[10, 66, 0, 139]);
            let ck = internet_checksum(0, &pkt[..ip]);
            pkt[10..12].copy_from_slice(&ck.to_be_bytes());
        }
        pkt[ip..ip + 2].copy_from_slice(&443u16.to_be_bytes());
        pkt[ip + 2..ip + 4].copy_from_slice(&51000u16.to_be_bytes());
        pkt[ip + 4..ip + 8].copy_from_slice(&0xFFFF_FF00u32.to_be_bytes());
        pkt[ip + 8..ip + 12].copy_from_slice(&0x0102_0304u32.to_be_bytes());
        pkt[ip + 12] = ((doff / 4) as u8) << 4;
        pkt[ip + 13] = flags;
        pkt[ip + 14..ip + 16].copy_from_slice(&501u16.to_be_bytes());
        pkt[ip + 20..ip + doff].copy_from_slice(&TS_OPTION);
        for (i, b) in pkt[ip + doff..].iter_mut().enumerate() {
            *b = i as u8;
        }
        let residual = if v6 {
            tcp_v6_checksum_residual(&pkt)
        } else {
            tcp_v4_checksum_residual(&pkt)
        };
        pkt[ip + 16..ip + 18].copy_from_slice(&residual.to_be_bytes());
        pkt
    }

    /// Every piece fits, is a valid packet on its own, and together the
    /// pieces carry the original payload at consecutive sequence numbers.
    fn assert_split_delivers(original: &[u8], pieces: &[Vec<u8>], budget: u16) {
        let v6 = original[0] >> 4 == 6;
        let ip = if v6 { IPV6_HEADER } else { IPV4_MIN_HEADER };
        let headers = ip + usize::from(original[ip + 12] >> 4) * 4;
        let seq0 = u32::from_be_bytes(original[ip + 4..ip + 8].try_into().unwrap());
        let mut carried = Vec::new();
        for (i, piece) in pieces.iter().enumerate() {
            assert!(piece.len() <= usize::from(budget), "piece {i} fits");
            if v6 {
                assert_eq!(
                    usize::from(u16::from_be_bytes([piece[4], piece[5]])),
                    piece.len() - IPV6_HEADER,
                    "piece {i} payload length"
                );
                assert_eq!(tcp_v6_checksum_residual(piece), 0, "piece {i} TCP checksum");
            } else {
                assert_eq!(
                    usize::from(u16::from_be_bytes([piece[2], piece[3]])),
                    piece.len(),
                    "piece {i} total length"
                );
                assert_eq!(
                    internet_checksum(0, &piece[..ip]),
                    0,
                    "piece {i} IP checksum"
                );
                assert_eq!(tcp_v4_checksum_residual(piece), 0, "piece {i} TCP checksum");
            }
            let seq = u32::from_be_bytes(piece[ip + 4..ip + 8].try_into().unwrap());
            assert_eq!(
                seq,
                seq0.wrapping_add(carried.len() as u32),
                "piece {i} starts where the previous one ended"
            );
            assert_eq!(
                piece[ip + 8..ip + 13],
                original[ip + 8..ip + 13],
                "piece {i} keeps the ack and the header length"
            );
            assert_eq!(
                piece[ip + 14..ip + 16],
                original[ip + 14..ip + 16],
                "piece {i} keeps the window"
            );
            assert_eq!(
                piece[ip + 20..headers],
                original[ip + 20..headers],
                "piece {i} keeps the options"
            );
            carried.extend_from_slice(&piece[headers..]);
        }
        assert_eq!(
            carried,
            original[headers..],
            "the payload arrives whole, in order"
        );
    }

    #[test]
    fn an_ipv4_segment_over_the_budget_is_cut_into_valid_segments_that_fit() {
        // ACK + PSH + FIN + CWR, sequence number about to wrap.
        let original = data_segment(false, 3000, 0x10 | 0x08 | 0x01 | 0x80);
        let pieces = split_tcp_segment(&original, 1076).expect("a data segment over the budget");
        assert_eq!(pieces.len(), 3);
        assert_split_delivers(&original, &pieces, 1076);
        let flags: Vec<u8> = pieces.iter().map(|p| p[20 + 13]).collect();
        assert_eq!(
            flags,
            [0x10 | 0x80, 0x10, 0x10 | 0x08 | 0x01],
            "CWR on the first piece, PSH and FIN on the last"
        );
    }

    #[test]
    fn an_ipv6_segment_over_the_budget_is_cut_into_valid_segments_that_fit() {
        let original = data_segment(true, 1400, 0x10);
        let pieces = split_tcp_segment(&original, 1076).expect("a data segment over the budget");
        assert_eq!(pieces.len(), 2);
        assert_split_delivers(&original, &pieces, 1076);
    }

    #[test]
    fn a_packet_that_is_not_a_cuttable_tcp_segment_is_left_alone() {
        let budget = 1076;
        let fits = data_segment(false, 900, 0x10);
        let mut udp = data_segment(false, 1400, 0x10);
        udp[9] = 17;
        let mut no_df = data_segment(false, 1400, 0x10);
        no_df[6] = 0;
        let mut fragment = data_segment(false, 1400, 0x10);
        fragment[6] = 0x60; // DF and MF
        let mut v6_extension = data_segment(true, 1400, 0x10);
        v6_extension[6] = 0; // hop-by-hop options header
        let mut lying_length = data_segment(false, 1400, 0x10);
        lying_length[2..4].copy_from_slice(&1500u16.to_be_bytes());
        let mut truncated_tcp = data_segment(false, 1400, 0x10);
        truncated_tcp[20 + 12] = 0xf0; // a 60-byte TCP header
        truncated_tcp.truncate(20 + 40);
        let cases = [
            ("fits", fits, budget),
            ("UDP", udp, budget),
            ("IPv4 without DF", no_df, budget),
            ("IPv4 fragment", fragment, budget),
            ("IPv6 extension header", v6_extension, budget),
            ("IP length disagrees", lying_length, budget),
            ("TCP header beyond the packet", truncated_tcp, 40),
            ("SYN", data_segment(false, 1400, 0x12), budget),
            ("RST", data_segment(false, 1400, 0x14), budget),
            ("URG", data_segment(false, 1400, 0x30), budget),
            (
                "no room after the headers",
                data_segment(false, 1400, 0x10),
                52,
            ),
            ("empty", Vec::new(), budget),
        ];
        for (what, pkt, budget) in cases {
            assert_eq!(split_tcp_segment(&pkt, budget), None, "{what}");
        }
    }

    #[test]
    fn is_tcp_syn_matches_only_syn_flagged_tcp() {
        assert!(is_tcp_syn(&v4_syn(&linux_syn_options(1460), 0x02)));
        assert!(is_tcp_syn(&v4_syn(&linux_syn_options(1460), 0x12)));
        assert!(is_tcp_syn(&v6_syn(&linux_syn_options(1440), 0x02)));
        // Established segment, UDP, dummy, runt: all false.
        assert!(!is_tcp_syn(&v4_syn(&linux_syn_options(1460), 0x10)));
        let mut udp = v4_syn(&linux_syn_options(1460), 0x02);
        udp[9] = 17;
        assert!(!is_tcp_syn(&udp));
        assert!(!is_tcp_syn(&[0xff; 64]));
        assert!(!is_tcp_syn(&[]));
    }

    /// MSS option surrounded by realistic neighbors: MSS, SACK-permitted,
    /// timestamps, NOP, window scale (Linux SYN layout).
    fn linux_syn_options(mss: u16) -> Vec<u8> {
        let mut o = vec![2, 4, 0, 0];
        o[2..4].copy_from_slice(&mss.to_be_bytes());
        o.extend_from_slice(&[4, 2]); // SACK permitted
        o.extend_from_slice(&[8, 10, 0, 1, 2, 3, 0, 0, 0, 0]); // timestamps
        o.extend_from_slice(&[1]); // NOP
        o.extend_from_slice(&[3, 3, 7]); // window scale
        assert!(o.len() % 4 == 0);
        o
    }

    #[test]
    fn clamps_v4_syn_mss_and_keeps_checksum_valid() {
        let mut pkt = v4_syn(&linux_syn_options(1460), 0x02);
        let r = clamp_syn_mss(&mut pkt, 1198);
        assert_eq!(r, Some((1460, 1158)));
        assert_eq!(
            tcp_v4_checksum_residual(&pkt),
            0,
            "checksum must stay valid"
        );
        // Re-clamp is a no-op (already fitting).
        assert_eq!(clamp_syn_mss(&mut pkt, 1198), None);
    }

    #[test]
    fn clamps_syn_ack_too() {
        let mut pkt = v4_syn(&linux_syn_options(1460), 0x12);
        assert_eq!(clamp_syn_mss(&mut pkt, 1000), Some((1460, 960)));
        assert_eq!(tcp_v4_checksum_residual(&pkt), 0);
    }

    #[test]
    fn clamps_v6_syn_with_60_byte_headers() {
        let mut pkt = v6_syn(&linux_syn_options(1440), 0x02);
        assert_eq!(clamp_syn_mss(&mut pkt, 1198), Some((1440, 1138)));
        assert_eq!(tcp_v6_checksum_residual(&pkt), 0);
    }

    #[test]
    fn leaves_fitting_mss_alone() {
        let mut pkt = v4_syn(&linux_syn_options(1160), 0x02);
        assert_eq!(clamp_syn_mss(&mut pkt, 1200), None);
    }

    #[test]
    fn never_clamps_below_floor() {
        let mut pkt = v4_syn(&linux_syn_options(1460), 0x02);
        assert_eq!(clamp_syn_mss(&mut pkt, 100), Some((1460, MSS_FLOOR)));
        assert_eq!(tcp_v4_checksum_residual(&pkt), 0);
    }

    #[test]
    fn ignores_non_syn_non_tcp_fragments_and_malformed() {
        // Established segment (ACK only).
        let mut ack = v4_syn(&linux_syn_options(1460), 0x10);
        assert_eq!(clamp_syn_mss(&mut ack, 1000), None);
        // UDP.
        let mut udp = v4_syn(&linux_syn_options(1460), 0x02);
        udp[9] = 17;
        assert_eq!(clamp_syn_mss(&mut udp, 1000), None);
        // Non-first fragment.
        let mut frag = v4_syn(&linux_syn_options(1460), 0x02);
        frag[6..8].copy_from_slice(&0x00b9u16.to_be_bytes());
        assert_eq!(clamp_syn_mss(&mut frag, 1000), None);
        // SYN without an MSS option.
        let mut bare = v4_syn(&[1, 1, 1, 1], 0x02);
        assert_eq!(clamp_syn_mss(&mut bare, 1000), None);
        // Truncated runt.
        let mut runt = vec![0x45, 0, 0, 10];
        assert_eq!(clamp_syn_mss(&mut runt, 1000), None);
        // DAITA dummy (non-IP first nibble).
        let mut dummy = vec![0xff; 64];
        assert_eq!(clamp_syn_mss(&mut dummy, 1000), None);
    }

    #[test]
    fn uplink_clamp_applies_the_proxy_budget_margin() {
        let mut pkt = v4_syn(&linux_syn_options(1460), 0x02);
        let r = clamp_uplink_syn(&mut pkt, 1200);
        // 1200 budget - 48 margin - 40 v4 headers: the literal pins the margin
        // value itself against silent drift.
        assert_eq!(
            r,
            Some((1460, 1112)),
            "the uplink leg must reserve the 48-byte proxy-budget margin for the exit's own transmit budget"
        );
        assert_eq!(
            tcp_v4_checksum_residual(&pkt),
            0,
            "checksum must stay valid"
        );
    }

    #[test]
    fn downlink_clamp_is_exact_with_no_margin() {
        let mut pkt = v4_syn(&linux_syn_options(1460), 0x02);
        let r = clamp_downlink_syn(&mut pkt, 1200);
        assert_eq!(
            r,
            Some((1460, 1200 - 40)),
            "the downlink leg clamps to this node's own precisely-known transmit budget"
        );
    }

    #[test]
    fn uplink_frag_needed_sources_the_tunnel_gateway_and_live_budget() {
        let dropped = v4_syn(&linux_syn_options(1460), 0x02);
        let ptb = uplink_frag_needed(&dropped, 1198).expect("ptb");
        assert_eq!(
            &ptb[12..16],
            &warrenguard_config::TUNNEL_GATEWAY_IP.octets(),
            "PTB source must be the single-homed tunnel gateway"
        );
        assert_eq!(
            u16::from_be_bytes([ptb[26], ptb[27]]),
            1198,
            "next-hop MTU carries the live budget"
        );
        let dropped6 = v6_syn(&linux_syn_options(1440), 0x02);
        let ptb6 = uplink_frag_needed(&dropped6, 1198).expect("ptb v6");
        assert_eq!(
            &ptb6[8..24],
            &warrenguard_config::TUNNEL_GATEWAY_IPV6.octets(),
            "v6 PTB source must be the single-homed tunnel gateway"
        );
    }

    #[test]
    fn ptb_v4_is_well_formed() {
        let dropped = v4_syn(&linux_syn_options(1460), 0x02);
        let ptb = build_frag_needed(&dropped, 1198, GW4, GW6).expect("ptb");
        assert_eq!(ptb[0] >> 4, 4);
        assert_eq!(ptb[9], 1, "ICMP");
        assert_eq!(&ptb[12..16], &GW4.octets(), "src = tunnel gateway");
        assert_eq!(&ptb[16..20], &dropped[12..16], "dst = dropped src");
        assert_eq!(ptb[20], 3, "dest unreachable");
        assert_eq!(ptb[21], 4, "frag needed");
        assert_eq!(u16::from_be_bytes([ptb[26], ptb[27]]), 1198, "next-hop MTU");
        assert_eq!(&ptb[28..48], &dropped[..20], "quotes the dropped header");
        assert_eq!(internet_checksum(0, &ptb[..20]), 0, "IP checksum valid");
        assert_eq!(internet_checksum(0, &ptb[20..]), 0, "ICMP checksum valid");
    }

    #[test]
    fn ptb_v6_is_well_formed() {
        let dropped = v6_syn(&linux_syn_options(1440), 0x02);
        let ptb = build_frag_needed(&dropped, 1198, GW4, GW6).expect("ptb");
        assert_eq!(ptb[0] >> 4, 6);
        assert_eq!(ptb[6], 58);
        assert_eq!(&ptb[8..24], &GW6.octets());
        assert_eq!(&ptb[24..40], &dropped[8..24]);
        assert_eq!(ptb[40], 2, "packet too big");
        assert_eq!(
            u32::from_be_bytes([ptb[44], ptb[45], ptb[46], ptb[47]]),
            1198
        );
        // Pseudo-header checksum residual must be zero.
        let mut seed: u32 = 0;
        for w in ptb[8..40].chunks_exact(2) {
            seed += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
        seed += (ptb.len() - 40) as u32;
        seed += 58;
        assert_eq!(internet_checksum(seed, &ptb[40..]), 0);
    }

    #[test]
    fn downlink_ptb_comes_from_the_address_the_dropped_packet_was_going_to() {
        let dropped = v4_syn(&linux_syn_options(1460), 0x02);
        let ptb = downlink_frag_needed(&dropped, 1076).expect("ptb");
        assert_eq!(&ptb[12..16], &dropped[16..20], "src = dropped dst");
        assert_eq!(&ptb[16..20], &dropped[12..16], "dst = dropped src");
        assert_eq!(u16::from_be_bytes([ptb[26], ptb[27]]), 1076, "next-hop MTU");
        assert_eq!(&ptb[28..48], &dropped[..20], "quotes the dropped header");
        assert_eq!(internet_checksum(0, &ptb[..20]), 0, "IP checksum valid");
        assert_eq!(internet_checksum(0, &ptb[20..]), 0, "ICMP checksum valid");

        let dropped6 = v6_syn(&linux_syn_options(1440), 0x02);
        let ptb6 = downlink_frag_needed(&dropped6, 1076).expect("ptb v6");
        assert_eq!(&ptb6[8..24], &dropped6[24..40], "src = dropped dst");
        assert_eq!(&ptb6[24..40], &dropped6[8..24], "dst = dropped src");
        assert_eq!(ptb6[40], 2, "packet too big");
        let mut seed: u32 = 0;
        for w in ptb6[8..40].chunks_exact(2) {
            seed += u32::from(u16::from_be_bytes([w[0], w[1]]));
        }
        seed += (ptb6.len() - 40) as u32;
        seed += 58;
        assert_eq!(internet_checksum(seed, &ptb6[40..]), 0, "ICMPv6 checksum");
    }

    #[test]
    fn downlink_ptb_is_never_sourced_from_a_non_unicast_destination() {
        let mut mcast = v4_syn(&linux_syn_options(1460), 0x02);
        mcast[16..20].copy_from_slice(&[224, 0, 0, 1]);
        assert!(downlink_frag_needed(&mcast, 1076).is_none());
        let mut mcast6 = v6_syn(&linux_syn_options(1440), 0x02);
        mcast6[24] = 0xff;
        assert!(downlink_frag_needed(&mcast6, 1076).is_none());
        assert!(downlink_frag_needed(&[0x45; 12], 1076).is_none());
        assert!(downlink_frag_needed(&[], 1076).is_none());
    }

    /// An IPv6 packet whose header chain is a hop-by-hop options header then a
    /// Fragment header at `offset` (in 8-byte units), with the more flag set.
    fn v6_fragment(offset: u16) -> Vec<u8> {
        let mut pkt = v6_syn(&linux_syn_options(1440), 0x02);
        let tcp = pkt.split_off(IPV6_HEADER);
        pkt[6] = 0;
        pkt.extend_from_slice(&[44, 0, 1, 4, 0, 0, 0, 0]);
        let frag = (offset << 3) | 1;
        pkt.extend_from_slice(&[6, 0]);
        pkt.extend_from_slice(&frag.to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0x2a, 0x2a]);
        pkt.extend_from_slice(&tcp);
        let payload = (pkt.len() - IPV6_HEADER) as u16;
        pkt[4..6].copy_from_slice(&payload.to_be_bytes());
        pkt
    }

    /// A non-initial fragment quotes no transport header, so the exit's
    /// conntrack cannot relate an error about it to any connection, the
    /// masquerade leaves it alone, and it would leave the exit from the
    /// client's tunnel address. RFC 1122 section 3.2.2 forbids it anyway.
    #[test]
    fn no_ptb_about_a_non_initial_fragment() {
        let mut later = v4_syn(&linux_syn_options(1460), 0x02);
        later[6..8].copy_from_slice(&185u16.to_be_bytes());
        assert!(downlink_frag_needed(&later, 1076).is_none(), "v4 downlink");
        assert!(uplink_frag_needed(&later, 1076).is_none(), "v4 uplink");
        assert!(
            downlink_frag_needed(&v6_fragment(185), 1076).is_none(),
            "v6"
        );
        assert!(
            uplink_frag_needed(&v6_fragment(185), 1076).is_none(),
            "v6 up"
        );
    }

    /// The first IPv6 fragment carries the ports, so it is related and
    /// answered.
    #[test]
    fn a_ptb_answers_the_first_v6_fragment() {
        assert!(downlink_frag_needed(&v6_fragment(0), 1076).is_some());
    }

    /// A chain that ends inside an extension header hides whether the packet
    /// is a later fragment.
    #[test]
    fn no_ptb_about_a_v6_chain_cut_inside_an_extension_header() {
        let mut cut = v6_fragment(0);
        cut.truncate(IPV6_HEADER + 8 + 2);
        assert!(downlink_frag_needed(&cut, 1076).is_none());
    }

    /// A server that let its datagram be fragmented still lowers its path MTU
    /// on the error and cuts the next ones to fit: measured on a real exit, a
    /// Linux server's 3000-byte non-DF UDP answers went from 0 of 5 delivered
    /// whole to 4 of 5 once the first fragment was answered. That first
    /// fragment carries the ports, so conntrack relates the error.
    #[test]
    fn the_downlink_answers_the_first_fragment_of_a_datagram_that_allowed_fragmentation() {
        let mut first = v4_syn(&linux_syn_options(1460), 0x02);
        first[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(downlink_frag_needed(&first, 1076).is_some(), "MF, no DF");
        first[6..8].copy_from_slice(&0u16.to_be_bytes());
        assert!(downlink_frag_needed(&first, 1076).is_some(), "no DF");
    }

    #[test]
    fn ptb_never_answers_icmp_errors_or_non_unicast() {
        // ICMPv4 time-exceeded as the dropped packet: no PTB about it.
        let mut icmp_err = vec![0u8; 56];
        icmp_err[0] = 0x45;
        icmp_err[9] = 1;
        icmp_err[12..16].copy_from_slice(&[1, 2, 3, 4]);
        icmp_err[20] = 11;
        assert!(build_frag_needed(&icmp_err, 1198, GW4, GW6).is_none());
        // Echo request IS answered (it is not an error message).
        icmp_err[20] = 8;
        assert!(build_frag_needed(&icmp_err, 1198, GW4, GW6).is_some());
        // Multicast source: never.
        let mut mcast = v4_syn(&linux_syn_options(1460), 0x02);
        mcast[12..16].copy_from_slice(&[224, 0, 0, 1]);
        assert!(build_frag_needed(&mcast, 1198, GW4, GW6).is_none());
        // Non-IP garbage.
        assert!(build_frag_needed(&[0xff; 32], 1198, GW4, GW6).is_none());
        assert!(build_frag_needed(&[], 1198, GW4, GW6).is_none());
    }

    #[test]
    fn ptb_v6_quote_respects_1280_total() {
        let mut big = v6_syn(&linux_syn_options(1440), 0x02);
        big.resize(1500, 0xab);
        let orig_len = (big.len() - IPV6_HEADER) as u16;
        big[4..6].copy_from_slice(&orig_len.to_be_bytes());
        let t = IPV6_HEADER;
        let residual = tcp_v6_checksum_residual(&big);
        let old = u16::from_be_bytes([big[t + 16], big[t + 17]]);
        let fixed = incremental_checksum_update(old, residual, 0);
        let _ = fixed; // payload checksum irrelevant to the builder
        let ptb = build_frag_needed(&big, 1198, GW4, GW6).expect("ptb");
        assert_eq!(ptb.len(), 1280);
    }

    #[test]
    fn carrier_cap_reduces_the_budget_only_when_the_carrier_is_active() {
        // Native UDP path: the live budget passes through unchanged (identity),
        // so the carrier cap can never regress the native datapath.
        assert_eq!(carrier_capped_inner_mtu(1197, false), 1197);
        assert_eq!(carrier_capped_inner_mtu(1360, false), 1360);
        // Carrier active: a native-sized inner budget is capped to the carrier's
        // reduced, bench-validated ceiling (strictly below the native 1280-MTU
        // inner budget), so the MSS clamp / PTB size to the carrier frame.
        assert!(
            carrier_capped_inner_mtu(1197, true) < 1197,
            "a native-sized inner budget must be reduced on the carrier"
        );
        assert_eq!(carrier_capped_inner_mtu(1197, true), CARRIER_MAX_INNER_MTU);
        assert_eq!(carrier_capped_inner_mtu(1360, true), CARRIER_MAX_INNER_MTU);
        // A budget already under the ceiling is left alone even on the carrier.
        assert_eq!(carrier_capped_inner_mtu(900, true), 900);
    }

    #[test]
    fn full_size_inner_syn_is_clamped_on_the_carrier_but_not_on_the_native_path() {
        // A full-size inner SYN whose MSS fits a 1280-MTU packet.
        let native_budget = carrier_capped_inner_mtu(1360, false);
        let carrier_budget = carrier_capped_inner_mtu(1360, true);

        // Native path: the fitting MSS is left alone (byte-identical behaviour).
        let mut native = v4_syn(&linux_syn_options(1240), 0x02);
        assert_eq!(
            clamp_uplink_syn(&mut native, native_budget as u16),
            None,
            "the native UDP path must not clamp an MSS that already fits its grown MTU"
        );

        // Carrier path: the same SYN is clamped down so its sealed frame fits the
        // carrier's smaller datagram budget instead of black-holing.
        let mut carrier = v4_syn(&linux_syn_options(1240), 0x02);
        let clamped = clamp_uplink_syn(&mut carrier, carrier_budget as u16)
            .expect("the carrier path must clamp a full-size inner MSS");
        assert!(
            clamped.1 < 1240,
            "the clamped MSS ({}) must fit the carrier's reduced inner MTU",
            clamped.1
        );
        assert_eq!(
            tcp_v4_checksum_residual(&carrier),
            0,
            "the carrier-clamped SYN must stay checksum-valid"
        );
    }

    #[test]
    fn incremental_update_matches_full_recompute() {
        let mut pkt = v4_syn(&linux_syn_options(1460), 0x02);
        // Clamp, then verify against a from-scratch checksum.
        clamp_syn_mss(&mut pkt, 1198).expect("clamped");
        let t = IPV4_MIN_HEADER;
        let stored = u16::from_be_bytes([pkt[t + 16], pkt[t + 17]]);
        pkt[t + 16..t + 18].fill(0);
        let residual = tcp_v4_checksum_residual(&pkt);
        assert_eq!(stored, residual);
    }
}
