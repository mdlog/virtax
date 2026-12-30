use clap::Parser;
use virtax_network::{Ipv6, Ipv6Outside};

use super::*;

const PREFIX: [u8; 8] = [0xfd, 0x5a, 0x17, 0x2b, 0, 1, 0, 0];

fn started(with: &[&str]) -> Result<Flags, clap::Error> {
    Flags::try_parse_from(
        ["virtax-worker", "--config", "/etc/virtax/config.toml"]
            .into_iter()
            .chain(with.iter().copied()),
    )
}

fn refused(with: &[&str]) -> String {
    match started(with) {
        Ok(_) => panic!("{with:?} are taken"),
        Err(error) => error.to_string(),
    }
}

/// A worker started as every build before started it carries no IPv6: the
/// flags for it are all it takes to have none.
#[test]
fn a_worker_given_no_prefix_gives_its_machines_no_ipv6() {
    let flags = started(&["--outside", "eth0"]).expect("flags");
    assert_eq!(ipv6(&flags.node).expect("read"), None);
}

/// A prefix alone gives the machines IPv6 that leaves under the worker's own
/// address by the card IPv4 leaves by; with no such card, nothing of it
/// leaves.
#[test]
fn a_prefix_alone_leaves_by_the_outside_card_under_the_workers_address() {
    let flags =
        started(&["--outside", "eth0", "--ipv6-prefix", "fd5a:172b:1::/64"]).expect("flags");
    assert_eq!(
        ipv6(&flags.node).expect("read"),
        Some(Ipv6 {
            prefix: PREFIX,
            outside: Ipv6Outside::Nat,
            card: Some("eth0".parse().expect("a card")),
        })
    );
    let flags = started(&["--ipv6-prefix", "fd5a:172b:0001:0000::/64"]).expect("flags");
    assert_eq!(
        ipv6(&flags.node).expect("read"),
        Some(Ipv6 {
            prefix: PREFIX,
            outside: Ipv6Outside::Nat,
            card: None,
        })
    );
}

/// A card named for IPv6 is the one it leaves by, whatever card IPv4 leaves
/// by, and `direct` is taken as written.
#[test]
fn a_card_named_for_ipv6_is_taken_before_the_outside_card() {
    let flags = started(&[
        "--outside",
        "eth0",
        "--ipv6-prefix",
        "fd5a:172b:1::/64",
        "--ipv6-outside",
        "direct",
        "--ipv6-card",
        "eth1",
    ])
    .expect("flags");
    assert_eq!(
        ipv6(&flags.node).expect("read"),
        Some(Ipv6 {
            prefix: PREFIX,
            outside: Ipv6Outside::Direct,
            card: Some("eth1".parse().expect("a card")),
        })
    );
}

/// A prefix is an address and the length 64 with nothing set after its
/// first 64 bits: anything else is refused at the start, with the prefix it
/// would be where there is one.
#[test]
fn a_prefix_of_another_length_or_with_a_machines_bits_set_is_refused() {
    let longer = refused(&["--ipv6-prefix", "fd5a:172b:1::/56"]);
    assert!(
        longer.contains("an address and the length 64 such as fd5a:172b:1::/64"),
        "{longer}"
    );
    let unreadable = refused(&["--ipv6-prefix", "10.64.0.0/10"]);
    assert!(
        unreadable.contains("is not an IPv6 prefix for the machines"),
        "{unreadable}"
    );
    let bits = refused(&["--ipv6-prefix", "fd5a:172b:1::1/64"]);
    assert!(bits.contains("the prefix is fd5a:172b:1::/64"), "{bits}");
}

/// The way out and the card for IPv6 mean nothing without a prefix, and a
/// way out that is neither of the two is said with both.
#[test]
fn a_way_out_for_ipv6_is_nat_or_direct_and_asks_for_a_prefix() {
    let other = refused(&[
        "--ipv6-prefix",
        "fd5a:172b:1::/64",
        "--ipv6-outside",
        "routed",
    ]);
    assert!(
        other.contains("routed is no way to the outside over IPv6: nat or direct"),
        "{other}"
    );
    let alone = refused(&["--ipv6-outside", "direct"]);
    assert!(alone.contains("--ipv6-prefix"), "{alone}");
    let alone = refused(&["--ipv6-card", "eth1"]);
    assert!(alone.contains("--ipv6-prefix"), "{alone}");
}

/// Machines have their own addresses on a card's link only where there is
/// a card: `direct` with neither card named is refused.
#[test]
fn direct_without_any_card_is_refused() {
    let flags = started(&[
        "--ipv6-prefix",
        "fd5a:172b:1::/64",
        "--ipv6-outside",
        "direct",
    ])
    .expect("flags");
    let error = ipv6(&flags.node).expect_err("no card");
    assert!(
        error
            .to_string()
            .contains("no card is named: --ipv6-card or --outside"),
        "{error}"
    );
}
