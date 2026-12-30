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
            never: Vec::new(),
        })
    );
    let flags = started(&["--ipv6-prefix", "fd5a:172b:0001:0000::/64"]).expect("flags");
    assert_eq!(
        ipv6(&flags.node).expect("read"),
        Some(Ipv6 {
            prefix: PREFIX,
            outside: Ipv6Outside::Nat,
            card: None,
            never: Vec::new(),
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
            never: Vec::new(),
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

/// A block no machine reaches by way of the outside is named once for
/// each, and means nothing without a prefix.
#[test]
fn blocks_no_machine_reaches_are_named_once_each_and_ask_for_a_prefix() {
    let flags = started(&[
        "--outside",
        "eth0",
        "--ipv6-prefix",
        "fd5a:172b:1::/64",
        "--ipv6-never",
        "2001:db8:aa::/48",
        "--ipv6-never",
        "fd12:3456:789a:1::/64",
    ])
    .expect("flags");
    assert_eq!(
        ipv6(&flags.node).expect("read"),
        Some(Ipv6 {
            prefix: PREFIX,
            outside: Ipv6Outside::Nat,
            card: Some("eth0".parse().expect("a card")),
            never: vec![
                "2001:db8:aa::/48".parse().expect("a block"),
                "fd12:3456:789a:1::/64".parse().expect("a block"),
            ],
        })
    );
    let alone = refused(&["--ipv6-never", "2001:db8:aa::/48"]);
    assert!(alone.contains("--ipv6-prefix"), "{alone}");
}

/// A block is an address and a length of at most 128 with nothing set
/// after the length: anything else is refused at the start, an address
/// written where a block is meant with the block it lies in.
#[test]
fn a_block_that_does_not_read_or_has_bits_set_after_its_length_is_refused() {
    let named = |block| refused(&["--ipv6-prefix", "fd5a:172b:1::/64", "--ipv6-never", block]);
    let longer = named("2001:db8::/129");
    assert!(
        longer.contains("a prefix length of at most 128 such as 2001:db8:aa::/48"),
        "{longer}"
    );
    let unreadable = named("10.64.0.0/10");
    assert!(unreadable.contains("is not an IPv6 block"), "{unreadable}");
    let bits = named("fd00:ec2::254/32");
    assert!(bits.contains("it is an address in fd00:ec2::/32"), "{bits}");
}

/// More blocks than the worker's programs keep are refused at the start,
/// and as many as they keep are taken.
#[test]
fn more_blocks_than_the_programs_keep_are_refused() {
    let naming = |blocks: usize| {
        let mut with = vec!["--ipv6-prefix".to_owned(), "fd5a:172b:1::/64".to_owned()];
        for block in 0..blocks {
            with.push("--ipv6-never".to_owned());
            with.push(format!("2001:db8:{block:x}::/48"));
        }
        let with: Vec<&str> = with.iter().map(String::as_str).collect();
        ipv6(&started(&with).expect("flags").node)
    };
    let error = naming(Ipv6::MOST_NEVER + 1).expect_err("too many");
    assert!(
        error
            .to_string()
            .contains("--ipv6-never names 256 blocks, and a worker keeps at most 255"),
        "{error}"
    );
    let kept = naming(Ipv6::MOST_NEVER).expect("read").expect("a prefix");
    assert_eq!(kept.never.len(), Ipv6::MOST_NEVER);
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
