//! The tunnel pools a NAT-PMP server is bound for are the deployer's: any
//! prefix, any length.

use std::net::Ipv4Addr;

use warrenguard_natpmp_server::server::{SourcePrefix, SourcePrefixError};

#[test]
fn a_prefix_holds_the_addresses_under_its_length_and_no_others() {
    let pool: SourcePrefix = "100.64.0.0/10".parse().expect("prefix");
    assert!(pool.contains(Ipv4Addr::new(100, 64, 0, 1)));
    assert!(pool.contains(Ipv4Addr::new(100, 127, 255, 254)));
    assert!(!pool.contains(Ipv4Addr::new(100, 128, 0, 1)));
    assert!(!pool.contains(Ipv4Addr::new(10, 66, 0, 2)));
}

#[test]
fn host_bits_of_the_address_are_ignored() {
    let pool = SourcePrefix::new(Ipv4Addr::new(10, 66, 7, 9), 16).expect("prefix");
    assert_eq!(pool, "10.66.0.0/16".parse().expect("prefix"));
    assert!(pool.contains(Ipv4Addr::new(10, 66, 200, 1)));
}

#[test]
fn the_two_ends_of_the_length_range() {
    let everything: SourcePrefix = "0.0.0.0/0".parse().expect("prefix");
    assert!(everything.contains(Ipv4Addr::new(203, 0, 113, 5)));
    let one: SourcePrefix = "10.66.0.2/32".parse().expect("prefix");
    assert!(one.contains(Ipv4Addr::new(10, 66, 0, 2)));
    assert!(!one.contains(Ipv4Addr::new(10, 66, 0, 3)));
}

#[test]
fn a_length_past_32_is_refused() {
    assert_eq!(
        SourcePrefix::new(Ipv4Addr::UNSPECIFIED, 33),
        Err(SourcePrefixError::LengthTooLong)
    );
    assert_eq!(
        "10.0.0.0/33".parse::<SourcePrefix>(),
        Err(SourcePrefixError::LengthTooLong)
    );
}

#[test]
fn text_that_is_not_a_prefix_is_refused() {
    for text in [
        "10.66.0.0",
        "10.66.0.0/",
        "10.66.0/16",
        "10.66.0.0/x",
        "::1/128",
    ] {
        assert_eq!(
            text.parse::<SourcePrefix>(),
            Err(SourcePrefixError::Malformed),
            "{text}"
        );
    }
}
