//! The inner-packet helpers read client plaintext. Whatever the bytes, none
//! of them may panic: under `panic = "abort"` a panic on a client packet
//! stops the whole node.

use std::net::{Ipv4Addr, Ipv6Addr};

use proptest::prelude::*;
use warrenguard_transport_core::flow_hash_5tuple;
use warrenguard_transport_core::inner_mtu::{
    build_frag_needed, clamp_downlink_syn, clamp_syn_mss, clamp_uplink_syn, downlink_frag_needed,
    is_tcp_syn, uplink_frag_needed,
};
use warrenguard_transport_core::ip_parse::{
    TunnelPool, classify_destination, classify_source, extract_dst_ipv4, extract_dst_ipv6,
    extract_src_ipv4, extract_src_ipv6, source_ip_matches,
};

const CLIENT_V4: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 2);
const GATEWAY_V4: Ipv4Addr = Ipv4Addr::new(10, 66, 0, 1);
const GATEWAY_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);

/// Arbitrary bytes, and bytes whose first octet claims IPv4 or IPv6 with
/// any header length, so the helpers get past their version check.
fn packet() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..2048),
        (
            prop_oneof![0x40u8..=0x4f, 0x60u8..=0x6f],
            proptest::collection::vec(any::<u8>(), 0..128)
        )
            .prop_map(|(first, rest)| {
                let mut pkt = vec![first];
                pkt.extend(rest);
                pkt
            }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn the_mss_and_icmp_helpers_never_panic(pkt in packet(), budget in any::<u16>()) {
        let _ = is_tcp_syn(&pkt);
        let _ = clamp_syn_mss(&mut pkt.clone(), budget);
        let _ = clamp_uplink_syn(&mut pkt.clone(), budget);
        let _ = clamp_downlink_syn(&mut pkt.clone(), budget);
        let _ = uplink_frag_needed(&pkt, budget);
        let _ = downlink_frag_needed(&pkt, budget);
        let _ = build_frag_needed(&pkt, budget, GATEWAY_V4, GATEWAY_V6);
    }

    #[test]
    fn the_address_and_flow_parsers_never_panic(pkt in packet()) {
        let pool = TunnelPool::new(Ipv4Addr::new(10, 66, 0, 0), 16, GATEWAY_V4);
        let _ = extract_src_ipv4(&pkt);
        let _ = extract_src_ipv6(&pkt);
        let _ = extract_dst_ipv4(&pkt);
        let _ = extract_dst_ipv6(&pkt);
        let _ = classify_source(&pkt, CLIENT_V4, Some(GATEWAY_V6));
        let _ = source_ip_matches(&pkt, CLIENT_V4, None);
        let _ = classify_destination(&pkt, &pool);
        let _ = flow_hash_5tuple(&pkt);
    }
}
