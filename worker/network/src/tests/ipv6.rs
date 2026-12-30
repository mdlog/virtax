//! A worker given a prefix carries IPv6 for its machines beside IPv4, and
//! one given none, or whose kernel refuses a program for it, carries IPv4
//! as every build before did.

use std::net::Ipv6Addr;

use virtax_network_maps::v6;

use super::*;
use crate::netlink::Route6;
use crate::{Ipv6, Ipv6Outside};

const PREFIX: v6::Prefix = [0xfd, 0x5a, 0x17, 0x2b, 0, 1, 0, 0];

fn with_ipv6(settings: &Settings, outside: Ipv6Outside, card: Option<&str>) -> Settings {
    Settings {
        ipv6: Some(Ipv6 {
            prefix: PREFIX,
            outside,
            card: card.map(|card| card.parse().expect("a card")),
            never: Vec::new(),
        }),
        ..settings.clone()
    }
}

fn config6(network: &mut Network) -> maps::Config6 {
    let map = network
        .ebpf
        .map_mut(names::CONFIG6)
        .expect("the configuration for IPv6");
    aya::maps::Array::<_, maps::Config6>::try_from(map)
        .expect("an array")
        .get(&0, 0)
        .expect("the configuration can be read")
}

const NO_IPV6: maps::Config6 = maps::Config6 {
    prefix: [0; 8],
    outside: 0,
    flags: 0,
    advertisement: [0; v6::ROUTER_ADVERTISEMENT],
};

/// The names of the pins in `directory`, in order: none when it is not
/// there.
fn pinned(directory: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

fn both() -> [String; 2] {
    [
        kernel_name("at_the_machine_v6"),
        kernel_name("at_the_machine"),
    ]
}

#[test]
fn a_prefix_is_an_address_and_the_length_64_with_no_bit_of_a_machine_set() {
    assert_eq!(Ipv6::prefix("fd5a:172b:1::/64").expect("a prefix"), PREFIX);
    assert_eq!(
        Ipv6::prefix("fd5a:172b:0001:0000::/64").expect("written in full"),
        PREFIX
    );
    for unreadable in [
        "fd5a:172b:1::",
        "fd5a:172b:1::/48",
        "fd5a:172b:1::/128",
        "fd5a:172b:1::/064",
        "10.64.0.0/10",
        "fd5a:172b:1::/",
        "/64",
        "",
    ] {
        let error = Ipv6::prefix(unreadable).expect_err(unreadable);
        assert_eq!(
            error.to_string(),
            format!(
                "{unreadable:?} is not an IPv6 prefix for the machines, an address and the length 64 such as fd5a:172b:1::/64"
            )
        );
    }
    let error = Ipv6::prefix("fd5a:172b:1:0:a00::1/64").expect_err("a machine's bits");
    assert_eq!(
        error.to_string(),
        "the IPv6 prefix fd5a:172b:1:0:a00::1/64 has bits set after its first 64, which are a machine's to set: the prefix is fd5a:172b:1::/64"
    );
}

/// A worker's settings with `ipv6`, whose pins are nowhere: one that is
/// refused before anything is made never looks for them.
fn nowhere(ipv6: Ipv6) -> Settings {
    Settings {
        addresses: "10.64.0.0/10".parse().expect("a block"),
        gateway: Ipv4Addr::new(10, 64, 0, 1),
        this: THIS,
        mtu: 1450,
        name_servers: Vec::new(),
        underlay: THIS,
        pins: PathBuf::from("/nowhere"),
        outside: None,
        edges: Vec::new(),
        answered_from: Vec::new(),
        largest_segments: Vec::new(),
        endpoint: None,
        single_node: None,
        owners: None,
        single_node_ingress: false,
        ipv6: Some(ipv6),
    }
}

#[test]
fn direct_without_a_card_is_refused_before_anything_is_made() {
    let opened = Network::open(nowhere(Ipv6 {
        prefix: PREFIX,
        outside: Ipv6Outside::Direct,
        card: None,
        never: Vec::new(),
    }));
    assert!(
        matches!(opened, Err(Error::NoCardForDirect)),
        "{:?}",
        opened.err()
    );
}

/// The blocks `written`, as an operator names the ones no machine reaches.
fn blocks(written: &[&str]) -> Vec<crate::Block6> {
    written
        .iter()
        .map(|block| block.parse().expect("a block"))
        .collect()
}

/// As many blocks as an operator names at most, and `more` beyond them.
fn many_blocks(more: usize) -> Vec<crate::Block6> {
    (0..Ipv6::MOST_NEVER + more)
        .map(|block| {
            format!("2001:db8:{:x}::/48", block + 0x100)
                .parse()
                .expect("a block")
        })
        .collect()
}

#[test]
fn a_block_is_an_address_and_a_length_with_no_bit_set_after_it() {
    let block: crate::Block6 = "2001:db8:aa::/48".parse().expect("a block");
    assert_eq!(block.address(), ip("2001:db8:aa::"));
    assert_eq!(block.prefix(), 48);
    assert_eq!(block.to_string(), "2001:db8:aa::/48");
    assert_eq!(
        "2001:0db8:00aa:0000::/48".parse::<crate::Block6>().ok(),
        Some(block)
    );
    for written in [
        "::/0",
        "2001:db8::1/128",
        "fd00:ec2::/32",
        "2001:db8:aa::/47",
    ] {
        let block: crate::Block6 = written.parse().expect("a block");
        assert_eq!(block.to_string(), written);
    }
    // An address written where a block is meant is refused with the block
    // it lies in, and not taken for that block.
    for (written, lies_in) in [
        ("fd00:ec2::254/32", "fd00:ec2::/32"),
        ("2001:db8:ab::/47", "2001:db8:aa::/47"),
        ("2001:db8::1/127", "2001:db8::/127"),
        ("8000::/0", "::/0"),
    ] {
        let refused = written.parse::<crate::Block6>().expect_err("bits");
        assert!(
            matches!(&refused, Error::Block6Bits { block, .. } if block.to_string() == lies_in),
            "{refused}"
        );
        assert!(
            refused
                .to_string()
                .contains(&format!("it is an address in {lies_in}")),
            "{refused}"
        );
    }
    for written in [
        "2001:db8::/129",
        "2001:db8::/-1",
        "2001:db8::/",
        "2001:db8::",
        "2001:db8::/64/64",
        "10.64.0.0/10",
        "all",
    ] {
        let refused = written.parse::<crate::Block6>().expect_err("unreadable");
        assert!(matches!(refused, Error::Block6(_)), "{written}: {refused}");
    }
    // The block an address lies in, whatever it has set after the length.
    let address = ip("2001:db8:5:0:1234::7");
    assert_eq!(
        crate::Block6::of(address, 64).to_string(),
        "2001:db8:5::/64"
    );
    assert_eq!(crate::Block6::of(address, 0).to_string(), "::/0");
    assert_eq!(
        crate::Block6::of(address, 200).to_string(),
        "2001:db8:5:0:1234::7/128"
    );
}

#[test]
fn more_blocks_than_the_programs_keep_are_refused_before_anything_is_made() {
    let opened = Network::open(nowhere(Ipv6 {
        prefix: PREFIX,
        outside: Ipv6Outside::Nat,
        card: None,
        never: many_blocks(1),
    }));
    assert!(
        matches!(
            opened,
            Err(Error::TooManyNever6 {
                named: 256,
                most: 255
            })
        ),
        "{:?}",
        opened.err()
    );
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_worker_given_no_prefix_writes_nothing_for_ipv6_and_attaches_nothing_for_it() {
    isolated("ipv6-none", |settings| {
        let pins = settings.pins.clone();
        let mut network = Network::open(settings).expect("the network opens");
        assert_eq!(config6(&mut network), NO_IPV6);
        let index = network
            .tap(
                &tap("vx-six-none"),
                Scope::Cluster,
                Ipv4Addr::new(10, 0, 0, 2),
            )
            .expect("the tap");
        assert_eq!(
            attached(index, TcAttachType::Ingress),
            [kernel_name("at_the_machine")]
        );
        assert!(pins.join(names::CONFIG6).exists(), "the map is pinned");
        assert!(!pins.join(TAPS6).exists(), "no pins for IPv6");
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_worker_given_a_prefix_tells_its_programs_and_puts_the_one_for_ipv6_first_at_each_tap() {
    isolated("ipv6-given", |settings| {
        let pins = settings.pins.clone();
        let mut netlink = Netlink::open().expect("a netlink socket");
        netlink
            .make_pair("vx-six-card", "vx-six-peer")
            .expect("a card");
        let card = system::index("vx-six-card").expect("the card");
        let mut network =
            Network::open(with_ipv6(&settings, Ipv6Outside::Nat, Some("vx-six-card")))
                .expect("the network opens");
        assert_eq!(
            config6(&mut network),
            maps::Config6 {
                prefix: PREFIX,
                outside: card,
                flags: maps::flags6::ON,
                advertisement: v6::router_advertisement(&PREFIX, GATEWAY.octets(), 1450),
            }
        );
        let name = tap("vx-six");
        let index = network
            .tap(&name, Scope::Cluster, Ipv4Addr::new(10, 0, 0, 2))
            .expect("the tap");
        assert_eq!(attached(index, TcAttachType::Ingress), both());
        assert_eq!(pinned(&pins.join(TAPS)), ["vx-six"]);
        assert_eq!(pinned(&pins.join(TAPS6)), ["vx-six"]);
        // Asked again, the tap is as it was set up: one link of each.
        network
            .tap(&name, Scope::Cluster, Ipv4Addr::new(10, 0, 0, 2))
            .expect("the tap again");
        assert_eq!(attached(index, TcAttachType::Ingress), both());
        // The tap makes no IPv6 address of its own, with IPv6 as without.
        let made = std::fs::read_to_string("/proc/net/if_inet6").unwrap_or_default();
        assert!(!made.contains("vx-six\n"), "{made}");
        network.untap(&name).expect("untapped");
        assert!(pinned(&pins.join(TAPS)).is_empty());
        assert!(pinned(&pins.join(TAPS6)).is_empty());
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_card_for_ipv6_that_is_not_there_leaves_nothing_a_way_out_and_ipv4_as_it_was() {
    isolated("ipv6-no-card", |settings| {
        let mut network = Network::open(with_ipv6(&settings, Ipv6Outside::Nat, Some("vx-nowhere")))
            .expect("the network opens");
        let config = config6(&mut network);
        assert_eq!(config.outside, 0, "no card, nothing leaves");
        assert_eq!(config.flags, maps::flags6::ON);
        let index = network
            .tap(
                &tap("vx-six-lone"),
                Scope::Cluster,
                Ipv4Addr::new(10, 0, 0, 2),
            )
            .expect("the tap");
        assert_eq!(attached(index, TcAttachType::Ingress), both());
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_reopened_network_puts_both_its_programs_in_the_links_of_a_running_machines_tap() {
    isolated("ipv6-retake", |settings| {
        let pins = settings.pins.clone();
        let settings = with_ipv6(&settings, Ipv6Outside::Nat, None);
        let name = tap("vx-six-on");
        let machine = Ipv4Addr::new(10, 0, 0, 2);
        let found = [crate::FoundTap {
            tap: name.clone(),
            scope: Scope::Cluster,
            address: machine,
        }];
        let mut network = Network::open(settings.clone()).expect("the network opens");
        let index = network
            .tap(&name, Scope::Cluster, machine)
            .expect("the tap");
        let mut before = programs(&[(index, TcAttachType::Ingress)]);
        // Twice: a restart leaves one link of each on the tap, each with
        // the program of the worker that runs now, the one for IPv6 first.
        for restart in 0..2 {
            drop(network);
            network = Network::open(settings.clone()).expect("the network opens again");
            assert_eq!(
                programs(&[(index, TcAttachType::Ingress)]),
                before,
                "restart {restart}: the tap keeps what it had until its machine is found"
            );
            network.take_the_taps(&found);
            let after = programs(&[(index, TcAttachType::Ingress)]);
            assert_eq!(attached(index, TcAttachType::Ingress), both());
            assert!(
                after.iter().all(|program| !before.contains(program)),
                "restart {restart}: {before:?} then {after:?}"
            );
            assert_eq!(pinned(&pins.join(TAPS)), ["vx-six-on"]);
            assert_eq!(pinned(&pins.join(TAPS6)), ["vx-six-on"]);
            before = after;
        }
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_prefix_given_since_reaches_the_tap_of_a_machine_that_ran_on() {
    isolated("ipv6-since", |settings| {
        let pins = settings.pins.clone();
        let name = tap("vx-six-new");
        let machine = Ipv4Addr::new(10, 0, 0, 2);
        let mut network = Network::open(settings.clone()).expect("the network opens");
        let index = network
            .tap(&name, Scope::Cluster, machine)
            .expect("the tap");
        drop(network);
        let mut network = Network::open(with_ipv6(&settings, Ipv6Outside::Nat, None))
            .expect("the network opens with a prefix");
        assert_eq!(
            attached(index, TcAttachType::Ingress),
            [kernel_name("at_the_machine")],
            "until its machine is found"
        );
        network.take_the_taps(&[crate::FoundTap {
            tap: name,
            scope: Scope::Cluster,
            address: machine,
        }]);
        assert_eq!(attached(index, TcAttachType::Ingress), both());
        assert_eq!(pinned(&pins.join(TAPS6)), ["vx-six-new"]);
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_prefix_taken_away_detaches_every_program_for_ipv6_at_the_start() {
    isolated("ipv6-away", |settings| {
        let pins = settings.pins.clone();
        let name = tap("vx-six-off");
        let machine = Ipv4Addr::new(10, 0, 0, 2);
        let mut network =
            Network::open(with_ipv6(&settings, Ipv6Outside::Nat, None)).expect("the network opens");
        let index = network
            .tap(&name, Scope::Cluster, machine)
            .expect("the tap");
        assert_eq!(attached(index, TcAttachType::Ingress), both());
        drop(network);
        let mut network = Network::open(settings).expect("the network opens with no prefix");
        assert_eq!(config6(&mut network), NO_IPV6);
        assert_eq!(
            attached(index, TcAttachType::Ingress),
            [kernel_name("at_the_machine")],
            "before any machine is found"
        );
        assert!(!pins.join(TAPS6).exists(), "no pins for IPv6");
        network.take_the_taps(&[crate::FoundTap {
            tap: name,
            scope: Scope::Cluster,
            address: machine,
        }]);
        assert_eq!(
            attached(index, TcAttachType::Ingress),
            [kernel_name("at_the_machine")]
        );
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_kernel_that_refuses_a_program_for_ipv6_leaves_the_worker_ipv4_alone() {
    isolated("ipv6-refused", |settings| {
        let pins = settings.pins.clone();
        let name = tap("vx-six-not");
        let machine = Ipv4Addr::new(10, 0, 0, 2);
        let given = with_ipv6(&settings, Ipv6Outside::Nat, None);
        let mut network = Network::open(given.clone()).expect("the network opens");
        let index = network
            .tap(&name, Scope::Cluster, machine)
            .expect("the tap");
        drop(network);
        crate::network::IPV6_REFUSED.set(true);
        let mut network = Network::open(given).expect("the network opens all the same");
        crate::network::IPV6_REFUSED.set(false);
        assert_eq!(config6(&mut network), NO_IPV6);
        assert!(!pins.join(TAPS6).exists(), "no pins for IPv6");
        network.take_the_taps(&[crate::FoundTap {
            tap: name,
            scope: Scope::Cluster,
            address: machine,
        }]);
        assert_eq!(
            attached(index, TcAttachType::Ingress),
            [kernel_name("at_the_machine")]
        );
        let other = network
            .tap(
                &tap("vx-six-not2"),
                Scope::Cluster,
                Ipv4Addr::new(10, 0, 0, 3),
            )
            .expect("another tap");
        assert_eq!(
            attached(other, TcAttachType::Ingress),
            [kernel_name("at_the_machine")]
        );
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn remove_takes_every_pin_for_ipv6_away_with_the_rest() {
    isolated("ipv6-removed", |settings| {
        let pins = settings.pins.clone();
        let mut network =
            Network::open(with_ipv6(&settings, Ipv6Outside::Nat, None)).expect("the network opens");
        network
            .tap(
                &tap("vx-six-gone"),
                Scope::Cluster,
                Ipv4Addr::new(10, 0, 0, 2),
            )
            .expect("the tap");
        network.remove().expect("remove");
        assert!(!pins.exists(), "{:?}", pinned(&pins));
    });
}

fn gateway6() -> Ipv6Addr {
    Ipv6Addr::from(v6::global(&PREFIX, GATEWAY.octets()))
}

fn prefix6() -> Ipv6Addr {
    "fd5a:172b:1::".parse().expect("an address")
}

/// The route to every machine as a worker that translates their addresses
/// keeps it.
fn to_the_machines() -> Route6 {
    Route6 {
        destination: prefix6(),
        length: 64,
        mtu: Some(1450),
        source: Some(gateway6()),
    }
}

fn setting6(device: &str, name: &str) -> String {
    std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{device}/{name}"))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

/// A program in the place of nft, which keeps what it is given to load in
/// `written` and lists what `listed` holds, failing where there is none: a
/// test reads what the worker wrote, and answers as the host would.
fn scripted_nft(directory: &Path) -> PathBuf {
    let program = directory.join("nft");
    let directory = directory.display();
    std::fs::write(
        &program,
        format!(
            "#!/bin/sh\n\
             if [ \"$1\" = -f ]; then exec cat > {directory}/written; fi\n\
             exec cat {directory}/listed\n"
        ),
    )
    .expect("a program in the place of nft");
    std::fs::set_permissions(
        &program,
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .expect("runnable");
    program
}

/// What `keep` wrote through the program in the place of nft. A program
/// just written is busy for the instant another thread starts one of its
/// own: tried again then.
fn written_by(directory: &Path, keep: impl Fn() -> Result<(), Error>) -> String {
    for _ in 0..50 {
        match keep() {
            Ok(()) => {
                return std::fs::read_to_string(directory.join("written")).expect("written");
            }
            Err(Error::Nft(busy)) if busy.contains("busy") => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("{error}"),
        }
    }
    panic!("the program in the place of nft never runs");
}

const TABLE_BEGINS: &str = "table ip6 virtax-net {\n\
    \tset published { type ipv6_addr . inet_proto . inet_service; }\n\
    \tchain out { type nat hook postrouting priority srcnat; policy accept; }\n\
    \tchain forward { type filter hook forward priority filter; policy accept; }\n\
    }\n\
    flush chain ip6 virtax-net out\n\
    flush chain ip6 virtax-net forward\n\
    flush set ip6 virtax-net published\n";

const NONE_PUBLISHED: BTreeSet<crate::outside::Published6> = BTreeSet::new();

/// The address under the prefix of the machine whose address ends in
/// `last`, of 10.64.0.0/10 as the gateway is.
fn machine6(last: u8) -> Ipv6Addr {
    Ipv6Addr::from(v6::global(&PREFIX, [10, 64, 0, last]))
}

const ANSWERS_ALONE: &str = "add rule ip6 virtax-net forward oifname \"virtax-net0\" ct state established,related accept\n\
    add rule ip6 virtax-net forward oifname \"virtax-net0\" counter drop\n";

#[test]
fn the_table_for_ipv6_translates_what_machines_send_out_by_the_card_and_lets_only_answers_in() {
    let made = tempfile::tempdir().expect("a directory");
    crate::outside::NFT.with(|nft| *nft.borrow_mut() = Some(scripted_nft(made.path())));
    let nat = Ipv6 {
        prefix: PREFIX,
        outside: Ipv6Outside::Nat,
        card: Some("eth0".parse().expect("a card")),
        never: Vec::new(),
    };
    assert_eq!(
        written_by(made.path(), || crate::outside::keep6(
            &nat,
            DEVICE,
            &NONE_PUBLISHED
        )),
        format!(
            "{TABLE_BEGINS}add rule ip6 virtax-net out iifname \"virtax-net0\" oifname \"eth0\" ip6 saddr fd5a:172b:1::/64 masquerade\n{ANSWERS_ALONE}"
        )
    );
    // With no card nothing leaves, so nothing is translated: the machines
    // are still let nothing in that they did not ask for.
    let cardless = Ipv6 {
        card: None,
        ..nat.clone()
    };
    assert_eq!(
        written_by(made.path(), || crate::outside::keep6(
            &cardless,
            DEVICE,
            &NONE_PUBLISHED
        )),
        format!("{TABLE_BEGINS}{ANSWERS_ALONE}")
    );
    crate::outside::NFT.with(|nft| *nft.borrow_mut() = None);
}

#[test]
fn the_table_for_ipv6_on_the_cards_link_translates_nothing_and_lets_the_outside_open_published_ports_alone()
 {
    let made = tempfile::tempdir().expect("a directory");
    crate::outside::NFT.with(|nft| *nft.borrow_mut() = Some(scripted_nft(made.path())));
    let direct = Ipv6 {
        prefix: PREFIX,
        outside: Ipv6Outside::Direct,
        card: Some("eth0".parse().expect("a card")),
        never: Vec::new(),
    };
    let to_machines = "add rule ip6 virtax-net forward oifname \"virtax-net0\"";
    let rules = format!(
        "{to_machines} ct state established,related accept\n\
         {to_machines} icmpv6 type packet-too-big accept\n\
         {to_machines} tcp flags & (ack | rst) != 0 accept\n\
         {to_machines} ip6 daddr . meta l4proto . th dport @published accept\n\
         {to_machines} counter drop\n"
    );
    assert_eq!(
        written_by(made.path(), || crate::outside::keep6(
            &direct,
            DEVICE,
            &NONE_PUBLISHED
        )),
        format!("{TABLE_BEGINS}{rules}"),
        "no machine's port is published: no flow is opened from the outside"
    );
    let published = BTreeSet::from([
        (machine6(3), maps::protocol::UDP, 53),
        (machine6(2), maps::protocol::TCP, 8080),
    ]);
    assert_eq!(
        written_by(made.path(), || crate::outside::keep6(
            &direct, DEVICE, &published
        )),
        format!(
            "{TABLE_BEGINS}{rules}add element ip6 virtax-net published {{ fd5a:172b:1::aff:fe40:2 . 6 . 8080, fd5a:172b:1::aff:fe40:3 . 17 . 53 }}\n"
        )
    );
    crate::outside::NFT.with(|nft| *nft.borrow_mut() = None);
}

#[test]
fn the_table_for_ipv6_on_the_cards_link_is_held_only_with_the_ports_it_was_written_with() {
    let made = tempfile::tempdir().expect("a directory");
    crate::outside::NFT.with(|nft| *nft.borrow_mut() = Some(scripted_nft(made.path())));
    let direct = Ipv6 {
        prefix: PREFIX,
        outside: Ipv6Outside::Direct,
        card: Some("eth0".parse().expect("a card")),
        never: Vec::new(),
    };
    let held = |listed: &str, published: &BTreeSet<crate::outside::Published6>| {
        std::fs::write(made.path().join("listed"), listed).expect("listed");
        (0..50)
            .find_map(
                |_| match crate::outside::holds6(&direct, DEVICE, published) {
                    Ok(held) => Some(held),
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(20));
                        None
                    }
                },
            )
            .expect("the program in the place of nft runs")
    };
    // As nft lists it with numbers for names, two elements over two lines.
    let elements = "\t\telements = { fd5a:172b:1::aff:fe40:3 . 17 . 53,\n\t\t\t     fd5a:172b:1::aff:fe40:2 . 6 . 8080 }\n";
    let opened =
        "\t\toifname \"virtax-net0\" ip6 daddr . meta l4proto . th dport @published accept\n";
    let table = |elements: &str, opened: &str| {
        format!(
            "table ip6 virtax-net {{\n\
             \tset published {{\n\t\ttype ipv6_addr . inet_proto . inet_service\n{elements}\t}}\n\n\
             \tchain out {{\n\t\ttype nat hook postrouting priority 100; policy accept;\n\t}}\n\n\
             \tchain forward {{\n\t\ttype filter hook forward priority 0; policy accept;\n\
             \t\toifname \"virtax-net0\" ct state 0x2,0x4 accept\n\
             \t\toifname \"virtax-net0\" icmpv6 type 2 accept\n\
             \t\toifname \"virtax-net0\" tcp flags 0x4,0x10 accept\n\
             {opened}\
             \t\toifname \"virtax-net0\" counter packets 3 bytes 240 drop\n\
             \t}}\n}}\n"
        )
    };
    let published = BTreeSet::from([
        (machine6(2), maps::protocol::TCP, 8080),
        (machine6(3), maps::protocol::UDP, 53),
    ]);
    let whole = table(elements, opened);
    assert!(held(&whole, &published), "{whole}");
    assert!(held(&table("", opened), &NONE_PUBLISHED));
    assert!(!held(&table("", opened), &published), "the ports are wiped");
    assert!(
        !held(&whole, &NONE_PUBLISHED),
        "ports are open that no public port points at"
    );
    let one = BTreeSet::from([(machine6(2), maps::protocol::TCP, 8080)]);
    assert!(!held(&whole, &one), "a port more than was written");
    assert!(
        !held(&table(elements, ""), &published),
        "nothing lets the outside in to the ports"
    );
    crate::outside::NFT.with(|nft| *nft.borrow_mut() = None);
}

#[test]
fn the_table_for_ipv6_is_held_only_as_it_was_written() {
    let made = tempfile::tempdir().expect("a directory");
    crate::outside::NFT.with(|nft| *nft.borrow_mut() = Some(scripted_nft(made.path())));
    let nat = Ipv6 {
        prefix: PREFIX,
        outside: Ipv6Outside::Nat,
        card: Some("eth0".parse().expect("a card")),
        never: Vec::new(),
    };
    let held = |listed: Option<&str>| {
        let path = made.path().join("listed");
        match listed {
            Some(listed) => std::fs::write(&path, listed).expect("listed"),
            None => drop(std::fs::remove_file(&path)),
        }
        (0..50)
            .find_map(
                |_| match crate::outside::holds6(&nat, DEVICE, &NONE_PUBLISHED) {
                    Ok(held) => Some(held),
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(20));
                        None
                    }
                },
            )
            .expect("the program in the place of nft runs")
    };
    let out = "\tchain out {\n\t\ttype nat hook postrouting priority 100; policy accept;\n\t\tiifname \"virtax-net0\" oifname \"eth0\" ip6 saddr fd5a:172b:1::/64 masquerade\n\t}\n";
    let accept = "\t\toifname \"virtax-net0\" ct state established,related accept\n";
    let drop = "\t\toifname \"virtax-net0\" counter packets 12 bytes 960 drop\n";
    let forward = |rules: &str| {
        format!(
            "\tchain forward {{\n\t\ttype filter hook forward priority 0; policy accept;\n{rules}\t}}\n"
        )
    };
    let table = |chains: &str| format!("table ip6 virtax-net {{\n{chains}}}\n");
    let whole = table(&format!("{out}\n{}", forward(&format!("{accept}{drop}"))));
    assert!(held(Some(&whole)), "{whole}");
    assert!(!held(None), "no table");
    assert!(!held(Some(&table(&format!("{out}\n{}", forward(accept))))));
    assert!(!held(Some(&table(&format!("{out}\n{}", forward(drop))))));
    assert!(!held(Some(&table(&forward(&format!("{accept}{drop}"))))));
    assert!(
        !held(Some(&whole.replace("\"eth0\"", "\"eth1\""))),
        "another card's"
    );
    crate::outside::NFT.with(|nft| *nft.borrow_mut() = None);
}

#[test]
fn a_router_the_kernel_heard_of_itself_is_lost_to_forwarding_unless_its_device_still_hears() {
    // As /proc/net/ipv6_route gives them: a router heard of by the kernel
    // on enp0s2 and on eth2, one a program of the host's wrote on eth1,
    // and the route of a prefix an advertisement gave.
    let routes = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000002 00000400 00000001 00000000 00450003   enp0s2\n\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003     eth1\n\
fec00000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00440001   enp0s2\n\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000009 00000400 00000001 00000000 00450003     eth2\n";
    let lost = |enp0s2: &'static str| {
        system::routers_lost_to_forwarding(routes, |device| match device {
            "enp0s2" => Some(enp0s2.to_owned()),
            "eth2" => Some("2".to_owned()),
            _ => Some("1".to_owned()),
        })
    };
    assert_eq!(lost("1"), BTreeSet::from(["enp0s2".to_owned()]));
    assert_eq!(lost("0"), BTreeSet::from(["enp0s2".to_owned()]));
    assert!(
        lost("2").is_empty(),
        "it hears its router while it forwards"
    );
    assert!(system::routers_lost_to_forwarding("", |_| None).is_empty());
}

/// What `ip -6` says to `arguments`.
fn ip6(arguments: &[&str]) -> String {
    let done = std::process::Command::new("ip")
        .arg("-6")
        .args(arguments)
        .output()
        .expect("ip runs");
    assert!(
        done.status.success(),
        "ip -6 {arguments:?}: {}",
        String::from_utf8_lossy(&done.stderr)
    );
    String::from_utf8_lossy(&done.stdout).into_owned()
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn an_ipv6_address_and_a_route_with_its_largest_packet_and_source_are_added_listed_and_removed() {
    isolated("ipv6-netlink", |_| {
        let mut netlink = Netlink::open().expect("a netlink socket");
        netlink.make_pair("vx-six-a", "vx-six-b").expect("a pair");
        let index = system::index("vx-six-a").expect("the device");
        netlink.set(index, Change::Up).expect("up");
        let address = gateway6();
        netlink.add_address6(index, address).expect("added");
        netlink.add_address6(index, address).expect("added again");
        assert_eq!(
            netlink.addresses6(index).expect("addresses"),
            [(address, true)],
            "the device's own, and never the host's choice to send from"
        );
        assert!(!netlink.sends_from6(index).expect("read"));
        let route = to_the_machines();
        netlink.add_route6(index, &route).expect("routed");
        netlink.add_route6(index, &route).expect("routed again");
        assert_eq!(netlink.routes6(index).expect("routes"), [route]);
        // Another largest packet takes the place of the first.
        let smaller = Route6 {
            mtu: Some(1400),
            ..route
        };
        netlink.add_route6(index, &smaller).expect("routed anew");
        assert_eq!(netlink.routes6(index).expect("routes"), [smaller]);
        netlink.add_route6(index, &route).expect("routed as before");
        assert_eq!(netlink.routes6(index).expect("routes"), [route]);
        // The route loses its source with the address, and says so when
        // read back.
        netlink.remove_address6(index, address).expect("removed");
        assert!(netlink.addresses6(index).expect("addresses").is_empty());
        assert_eq!(
            netlink.routes6(index).expect("routes"),
            [Route6 {
                source: None,
                ..route
            }]
        );
        netlink
            .remove_route6(index, prefix6(), 64)
            .expect("unrouted");
        assert!(netlink.routes6(index).expect("routes").is_empty());
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn the_host_sends_from_the_gateways_address_to_a_machine_and_never_elsewhere() {
    isolated("ipv6-source", |_| {
        let mut netlink = Netlink::open().expect("a netlink socket");
        netlink.make_pair("vx-six-a", "vx-six-b").expect("a pair");
        netlink.make_pair("vx-six-c", "vx-six-d").expect("a card");
        for device in ["vx-six-a", "vx-six-b", "vx-six-c", "vx-six-d"] {
            let index = system::index(device).expect("the device");
            netlink.set(index, Change::Up).expect("up");
        }
        let index = system::index("vx-six-a").expect("the device");
        let card = system::index("vx-six-c").expect("the card");
        let gateway = gateway6();
        netlink.add_address6(index, gateway).expect("added");
        netlink
            .add_route6(index, &to_the_machines())
            .expect("routed");
        let to_a_machine = ip6(&["route", "get", "fd5a:172b:1::aff:fe00:2"]);
        assert!(
            to_a_machine.contains(&format!("src {gateway} ")),
            "{to_a_machine}"
        );
        // A card with an address of global scope, and two ways out: by the
        // card, and by the very device that has the gateway's address.
        assert!(!netlink.sends_from6(card).expect("read"));
        ip6(&[
            "addr",
            "add",
            "2001:db8:5::1/64",
            "dev",
            "vx-six-c",
            "nodad",
        ]);
        ip6(&["route", "add", "2001:db8:8::/64", "dev", "vx-six-c"]);
        ip6(&["route", "add", "2001:db8:9::/64", "dev", "vx-six-a"]);
        assert!(netlink.sends_from6(card).expect("read"));
        for elsewhere in ["2001:db8:8::8", "2001:db8:9::9"] {
            let chosen = ip6(&["route", "get", elsewhere]);
            assert!(chosen.contains("src 2001:db8:5::1 "), "{chosen}");
        }
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_worker_given_a_prefix_sets_the_host_up_to_carry_ipv6_to_its_machines_and_out_by_the_card() {
    isolated("ipv6-host", |settings| {
        let pins = settings.pins.clone();
        let mut netlink = Netlink::open().expect("a netlink socket");
        netlink
            .make_pair("vx-six-out", "vx-six-outp")
            .expect("a card");
        let settings = with_ipv6(&settings, Ipv6Outside::Nat, Some("vx-six-out"));
        let mut network = Network::open(settings.clone()).expect("the network opens");
        let tunnel = system::index(TUNNEL).expect("the tunnel");
        let device = system::index(DEVICE).expect("the device");
        let first = [
            (tunnel, TcAttachType::Ingress, "from_other_hosts"),
            (device, TcAttachType::Egress, "from_this_host"),
        ];
        for (index, hook, name) in first {
            assert_eq!(
                attached(index, hook),
                [kernel_name(&format!("{name}_v6")), kernel_name(name)]
            );
            assert!(pins.join(format!("{name}_v6")).exists(), "{name}_v6");
        }
        assert_eq!(
            network.netlink.addresses6(device).expect("addresses"),
            [(gateway6(), true)]
        );
        assert_eq!(
            network.netlink.routes6(device).expect("routes"),
            [to_the_machines()]
        );
        assert_eq!(setting6(DEVICE, "forwarding"), "1");
        if Path::new("/proc/sys/net/ipv6/conf/all/force_forwarding").exists() {
            assert_eq!(setting6(DEVICE, "force_forwarding"), "1");
            assert_eq!(setting6("vx-six-out", "force_forwarding"), "1");
        }
        assert_eq!(
            setting6("vx-six-out", "forwarding"),
            "0",
            "the card's own, which nothing asks for where it answers no neighbour"
        );
        let listed = nft(&["list", "table", "ip6", "virtax-net"]).expect("the table");
        assert!(
            listed.contains("oifname \"vx-six-out\" ip6 saddr fd5a:172b:1::/64 masquerade"),
            "{listed}"
        );
        let written = network.ipv6_written().expect("written");
        assert!(crate::ipv6_holds(&written).expect("read back"), "{listed}");
        // An apply keeps what is there, and puts back what was taken away.
        network
            .netlink
            .remove_route6(device, prefix6(), 64)
            .expect("taken away behind the worker");
        network.apply(&Routes::default()).expect("applied");
        assert_eq!(
            network.netlink.routes6(device).expect("routes"),
            [to_the_machines()]
        );
        // An address the host may choose in the place of the worker's, with
        // which the route lost its source, is put right as well.
        network
            .netlink
            .remove_address6(device, gateway6())
            .expect("taken away behind the worker");
        ip6(&[
            "addr",
            "add",
            &format!("{}/128", gateway6()),
            "dev",
            DEVICE,
            "nodad",
        ]);
        assert_eq!(
            network.netlink.addresses6(device).expect("addresses"),
            [(gateway6(), false)]
        );
        network.apply(&Routes::default()).expect("applied");
        assert_eq!(
            network.netlink.addresses6(device).expect("addresses"),
            [(gateway6(), true)]
        );
        assert_eq!(
            network.netlink.routes6(device).expect("routes"),
            [to_the_machines()]
        );
        // A table wiped behind the worker is found and written again.
        nft(&["flush", "ruleset"]).expect("wiped");
        assert!(!crate::ipv6_holds(&written).expect("read back"));
        network.ipv6_again().expect("written again");
        assert!(crate::ipv6_holds(&written).expect("read back"));
        // A restart leaves one link of each, with the programs of the
        // worker that runs now.
        let before = programs(&first.map(|(index, hook, _)| (index, hook)));
        drop(network);
        let network = Network::open(settings).expect("the network opens again");
        let after = programs(&first.map(|(index, hook, _)| (index, hook)));
        assert_eq!(after.len(), 4, "{after:?}");
        assert!(
            after.iter().all(|program| !before.contains(program)),
            "{before:?} then {after:?}"
        );
        for (index, hook, name) in first {
            assert_eq!(
                attached(index, hook),
                [kernel_name(&format!("{name}_v6")), kernel_name(name)]
            );
        }
        drop(network);
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn the_largest_packet_said_to_the_machines_and_routed_to_them_is_the_one_the_worker_is_set_to() {
    isolated("ipv6-largest", |settings| {
        let settings = Settings {
            mtu: 1500,
            ..with_ipv6(&settings, Ipv6Outside::Nat, None)
        };
        let mut network = Network::open(settings).expect("the network opens");
        assert_eq!(
            config6(&mut network).advertisement,
            v6::router_advertisement(&PREFIX, GATEWAY.octets(), 1500)
        );
        let device = system::index(DEVICE).expect("the device");
        assert_eq!(
            network.netlink.routes6(device).expect("routes"),
            [Route6 {
                mtu: Some(1500),
                ..to_the_machines()
            }]
        );
        let tap = tap("vx-six-l");
        network
            .tap(&tap, Scope::Cluster, Ipv4Addr::new(10, 0, 0, 2))
            .expect("the tap");
        network
            .ebpf
            .map_mut(names::ASKED6)
            .and_then(|map| aya::maps::HashMap::<_, Address, u64>::try_from(map).ok())
            .expect("the map of those that asked")
            .insert(&[10, 0, 0, 2], &1, 0)
            .expect("asked");
        let due = network
            .due_to_the_machines(true)
            .expect("due")
            .advertisements;
        assert_eq!(due.len(), 1);
        let frame = due[0].1;
        assert_eq!(
            frame[frame.len() - v6::ROUTER_ADVERTISEMENT..],
            v6::router_advertisement(&PREFIX, GATEWAY.octets(), 1500)
        );
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_prefix_taken_away_leaves_nothing_of_ipv6_on_the_host() {
    isolated("ipv6-left", |settings| {
        let pins = settings.pins.clone();
        let network =
            Network::open(with_ipv6(&settings, Ipv6Outside::Nat, None)).expect("the network opens");
        let tunnel = system::index(TUNNEL).expect("the tunnel");
        let device = system::index(DEVICE).expect("the device");
        assert!(nft(&["list", "table", "ip6", "virtax-net"]).is_ok());
        drop(network);
        let mut network = Network::open(settings).expect("the network opens with no prefix");
        assert_eq!(config6(&mut network), NO_IPV6);
        assert_eq!(
            attached(tunnel, TcAttachType::Ingress),
            [kernel_name("from_other_hosts")]
        );
        assert_eq!(
            attached(device, TcAttachType::Egress),
            [kernel_name("from_this_host")]
        );
        for name in ["from_other_hosts_v6", "from_this_host_v6", TAPS6] {
            assert!(!pins.join(name).exists(), "{name}");
        }
        assert!(nft(&["list", "table", "ip6", "virtax-net"]).is_err());
        assert!(
            network
                .netlink
                .addresses6(device)
                .expect("addresses")
                .is_empty()
        );
        assert!(network.netlink.routes6(device).expect("routes").is_empty());
        assert_eq!(
            network.netlink.addresses(device).expect("addresses"),
            [GATEWAY],
            "IPv4 as it was"
        );
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_card_made_anew_is_found_by_the_look_and_the_programs_are_told_of_it() {
    isolated("ipv6-card-anew", |settings| {
        let mut netlink = Netlink::open().expect("a netlink socket");
        netlink
            .make_pair("vx-six-again", "vx-six-againp")
            .expect("a card");
        let was = system::index("vx-six-again").expect("the card");
        let mut network =
            Network::open(with_ipv6(&settings, Ipv6Outside::Nat, Some("vx-six-again")))
                .expect("the network opens");
        assert_eq!(config6(&mut network).outside, was);
        let written = network.ipv6_written().expect("written");
        assert!(crate::ipv6_holds(&written).expect("read back"));
        netlink.remove(was).expect("the card goes");
        netlink
            .make_pair("vx-six-again", "vx-six-againp")
            .expect("the card again");
        let now = system::index("vx-six-again").expect("the card");
        assert_ne!(now, was);
        assert!(!crate::ipv6_holds(&written).expect("read back"));
        network.ipv6_again().expect("told again");
        assert_eq!(config6(&mut network).outside, now);
        let written = network.ipv6_written().expect("written");
        assert!(crate::ipv6_holds(&written).expect("read back"));
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn the_hosts_tracking_of_a_connection_over_ipv6_is_forgotten_by_its_address() {
    isolated("ipv6-forgotten", |_| {
        if cannot_track() {
            return;
        }
        // A rule that looks at a connection's state has the host track
        // what passes it.
        for line in [
            "add table ip6 vx-six-tracked",
            "add chain ip6 vx-six-tracked out { type filter hook output priority 0; }",
            "add rule ip6 vx-six-tracked out ct state new counter",
        ] {
            let words: Vec<&str> = line.split(' ').collect();
            nft(&words).expect("a rule that tracks");
        }
        let socket = std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).expect("a socket");
        socket
            .send_to(b"once", (Ipv6Addr::LOCALHOST, 7000))
            .expect("sent");
        let other: Ipv6Addr = "2001:db8::7".parse().expect("an address");
        assert_eq!(
            crate::conntrack::forget6(|address| address == other).expect("read"),
            0,
            "no connection of another address"
        );
        let forgotten =
            crate::conntrack::forget6(|address| address == Ipv6Addr::LOCALHOST).expect("forgotten");
        assert!(forgotten >= 1, "{forgotten}");
        assert_eq!(
            crate::conntrack::forget6(|address| address == Ipv6Addr::LOCALHOST)
                .expect("read again"),
            0,
            "none is left"
        );
    });
}

/// The blocks the programs hold that no machine reaches over IPv6 by way of
/// the outside, as they are written, in order.
fn never6(network: &mut Network) -> Vec<String> {
    let never: LpmTrie<_, v6::Address6, u8> =
        LpmTrie::try_from(network.ebpf.map_mut(names::NEVER6).expect("the map")).expect("a trie");
    let mut held: Vec<String> = never
        .keys()
        .map(|key| {
            let key = key.expect("a key");
            let length = u8::try_from(key.prefix_len()).expect("a length");
            crate::Block6::of(Ipv6Addr::from(key.data()), length).to_string()
        })
        .collect();
    held.sort();
    held
}

/// Whether the programs find `address` under a block no machine reaches,
/// asked as they ask: the longest block it lies in, if any.
fn never_reached(network: &mut Network, address: &str) -> bool {
    let never: LpmTrie<_, v6::Address6, u8> =
        LpmTrie::try_from(network.ebpf.map_mut(names::NEVER6).expect("the map")).expect("a trie");
    never
        .get(&aya::maps::lpm_trie::Key::new(128, ip(address).octets()), 0)
        .is_ok()
}

fn ip(written: &str) -> Ipv6Addr {
    written.parse().expect("an address")
}

/// `settings` with `never` for the blocks its operator names.
fn naming(mut settings: Settings, never: Vec<crate::Block6>) -> Settings {
    if let Some(ipv6) = &mut settings.ipv6 {
        ipv6.never = never;
    }
    settings
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn no_machine_reaches_the_built_in_blocks_the_named_ones_and_the_links_of_the_cards_addresses() {
    isolated("ipv6-never", |settings| {
        let mut netlink = Netlink::open().expect("a netlink socket");
        netlink
            .make_pair("vx-six-nv", "vx-six-nvp")
            .expect("a card");
        let card = system::index("vx-six-nv").expect("the card");
        netlink.set(card, Change::Up).expect("the card up");
        // The card holds an address on a link of many, one alone, with
        // which it reaches its neighbours through a router, and the one
        // every device makes for its link, which says no link beyond it.
        for address in ["2001:db8:5::7/64", "fd12:3456:789a:1::9/128"] {
            ip6(&["addr", "add", address, "dev", "vx-six-nv", "nodad"]);
        }
        ip6(&["addr", "add", "fe80::7/64", "dev", "vx-six-nv", "nodad"]);
        let named = blocks(&["2001:db8:aa::/48", "2001:db8:5::/64"]);
        let mut network = Network::open(naming(
            with_ipv6(&settings, Ipv6Outside::Nat, Some("vx-six-nv")),
            named,
        ))
        .expect("the network opens");
        assert_eq!(
            never6(&mut network),
            [
                "2001:db8:5::/64",
                "2001:db8:aa::/48",
                "fd00:ec2::/32",
                "fd12:3456:789a:1::/64"
            ]
        );
        // As the programs ask: a node on the card's link, one beside the
        // card's lone address, a host the operator named, and where a
        // cloud answers an instance for its metadata.
        for address in [
            "2001:db8:5::1",
            "fd12:3456:789a:1:ffff::1",
            "2001:db8:aa:1::1",
            "fd00:ec2::254",
        ] {
            assert!(never_reached(&mut network, address), "{address}");
        }
        for address in [
            "2001:db8:6::1",
            "fd12:3456:789a:2::1",
            "fe80::1",
            "2606:4700::1",
        ] {
            assert!(!never_reached(&mut network, address), "{address}");
        }

        // The card comes to a link and leaves another: a look follows it.
        ip6(&[
            "addr",
            "add",
            "2001:db8:7::7/64",
            "dev",
            "vx-six-nv",
            "nodad",
        ]);
        ip6(&["addr", "del", "fd12:3456:789a:1::9/128", "dev", "vx-six-nv"]);
        network.keep_never6();
        assert_eq!(
            never6(&mut network),
            [
                "2001:db8:5::/64",
                "2001:db8:7::/64",
                "2001:db8:aa::/48",
                "fd00:ec2::/32"
            ]
        );
        // A link the operator named as well stays when the card's address
        // on it goes, and every block that is not a link of the card's
        // stays when the card itself goes.
        ip6(&["addr", "del", "2001:db8:5::7/64", "dev", "vx-six-nv"]);
        network.keep_never6();
        assert!(never_reached(&mut network, "2001:db8:5::1"));
        netlink.remove(card).expect("the card goes");
        network.keep_never6();
        assert_eq!(
            never6(&mut network),
            ["2001:db8:5::/64", "2001:db8:aa::/48", "fd00:ec2::/32"]
        );
        drop(network);

        // A worker that starts again with other blocks named keeps those:
        // what the run before kept for a block no longer named goes, and
        // what every cluster has stays.
        let mut network = Network::open(naming(
            with_ipv6(&settings, Ipv6Outside::Nat, None),
            blocks(&["2001:db8:bb::/48"]),
        ))
        .expect("the network opens again");
        assert_eq!(never6(&mut network), ["2001:db8:bb::/48", "fd00:ec2::/32"]);
        assert!(!never_reached(&mut network, "2001:db8:aa:1::1"));
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_card_whose_link_the_programs_have_no_room_for_leaves_the_worker_ipv4_alone() {
    isolated("ipv6-never-full", |settings| {
        let mut netlink = Netlink::open().expect("a netlink socket");
        netlink
            .make_pair("vx-six-nf", "vx-six-nfp")
            .expect("a card");
        ip6(&[
            "addr",
            "add",
            "2001:db8:5::7/64",
            "dev",
            "vx-six-nf",
            "nodad",
        ]);
        // As many blocks named as the programs keep: with no card, they
        // are all kept beside the ones every cluster has.
        let mut network = Network::open(naming(
            with_ipv6(&settings, Ipv6Outside::Nat, None),
            many_blocks(0),
        ))
        .expect("the network opens");
        assert_eq!(network.ipv6_prefix(), Some(PREFIX));
        assert_eq!(never6(&mut network).len(), maps::most::NEVER6 as usize);
        drop(network);
        // With a card, its link has no room: a machine would reach the
        // card's neighbours by way of the outside, so none has IPv6.
        let network = Network::open(naming(
            with_ipv6(&settings, Ipv6Outside::Nat, Some("vx-six-nf")),
            many_blocks(0),
        ))
        .expect("the network opens");
        assert_eq!(network.ipv6_prefix(), None);
    });
}

const PSH: u8 = 0x08;
const URG: u8 = 0x20;

/// The flags of the TCP segment `to` answers one of `flags` with, which
/// `from` sends it out of nowhere, as a segment of a flow no one has; none
/// where nothing comes back within a short while.
fn answer_over_tcp(from: (Ipv6Addr, u16), to: (Ipv6Addr, u16), flags: u8) -> Option<u8> {
    // SAFETY: socket has no memory preconditions; a descriptor it returns is owned by no one else.
    let raw = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_RAW, libc::IPPROTO_TCP) };
    assert!(raw >= 0, "a raw socket: {}", io::Error::last_os_error());
    // SAFETY: raw is a descriptor just opened here and owned by nothing else.
    let raw = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(raw) };
    let wait = libc::timeval {
        tv_sec: 0,
        tv_usec: 100_000,
    };
    // SAFETY: wait is a timeval that lives across the call, its size given.
    let set = unsafe {
        libc::setsockopt(
            std::os::fd::AsRawFd::as_raw_fd(&raw),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&raw const wait).cast(),
            u32::try_from(size_of::<libc::timeval>()).expect("small"),
        )
    };
    assert_eq!(set, 0, "a timeout: {}", io::Error::last_os_error());
    let mut segment = Vec::with_capacity(20);
    segment.extend(from.1.to_be_bytes());
    segment.extend(to.1.to_be_bytes());
    segment.extend(0x1234_5678_u32.to_be_bytes());
    segment.extend(0x0000_1000_u32.to_be_bytes());
    segment.extend([0x50, flags]);
    segment.extend(1024_u16.to_be_bytes());
    segment.extend([0, 0, 0, 0]);
    let mut pseudo = Vec::with_capacity(60);
    pseudo.extend(from.0.octets());
    pseudo.extend(to.0.octets());
    pseudo.extend(u32::try_from(segment.len()).expect("small").to_be_bytes());
    pseudo.extend([0, 0, 0, maps::protocol::TCP]);
    pseudo.extend(&segment);
    let sum = checksum(&pseudo);
    segment[16..18].copy_from_slice(&sum.to_be_bytes());
    let towards = libc::sockaddr_in6 {
        sin6_family: libc::sa_family_t::try_from(libc::AF_INET6).expect("a family"),
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: to.0.octets(),
        },
        sin6_scope_id: 0,
    };
    // SAFETY: segment and towards live across the call, their sizes given.
    let sent = unsafe {
        libc::sendto(
            std::os::fd::AsRawFd::as_raw_fd(&raw),
            segment.as_ptr().cast(),
            segment.len(),
            0,
            (&raw const towards).cast(),
            libc::socklen_t::try_from(size_of::<libc::sockaddr_in6>()).expect("a length"),
        )
    };
    assert_eq!(
        usize::try_from(sent).ok(),
        Some(segment.len()),
        "sendto: {}",
        io::Error::last_os_error()
    );
    let began = std::time::Instant::now();
    let mut taken = [0_u8; 1500];
    while began.elapsed() < Duration::from_millis(600) {
        // SAFETY: taken is a buffer of its given size that lives across the call.
        let read = unsafe {
            libc::recv(
                std::os::fd::AsRawFd::as_raw_fd(&raw),
                taken.as_mut_ptr().cast(),
                taken.len(),
                0,
            )
        };
        let Ok(read) = usize::try_from(read) else {
            continue;
        };
        // What a raw socket takes over IPv6 begins after the IPv6 header.
        let tcp = &taken[..read];
        if read >= 14
            && u16::from_be_bytes([tcp[0], tcp[1]]) == to.1
            && u16::from_be_bytes([tcp[2], tcp[3]]) == from.1
        {
            return Some(tcp[13]);
        }
    }
    None
}

/// The table for IPv6 on the card's link between an outside and a machine,
/// each with a kernel of its own. What the outside sends a machine out of
/// nowhere says nothing of which ports listen there that no public port
/// points at: a closed port and a listening one answer alike, or the
/// segment never reaches them. A flow the machine opened, and the host has
/// no record of, goes on all the same.
#[test]
#[ignore = "needs CAP_NET_ADMIN: ./check runs it with sudo"]
fn the_table_on_the_cards_link_says_nothing_of_what_listens_and_lets_a_flow_the_host_never_saw_go_on()
 {
    if Named::cannot_be_made() || cannot_track() {
        return;
    }
    let out = Named::new("vx-six-o");
    let host = Named::new("vx-six-w");
    let machine = Named::new("vx-six-m");
    let outside: Ipv6Addr = "2001:db8:6::2".parse().expect("an address");
    let gateway = machine6(1);
    let own = machine6(2);
    sh(&format!(
        "ip -n {h} link add card type veth peer name cable netns {o}
ip -n {h} link add {DEVICE} type veth peer name eth0 netns {m}
ip netns exec {h} sysctl -qw net.ipv6.conf.all.forwarding=1
ip -n {h} link set card up
ip -n {h} addr add 2001:db8:6::1/64 dev card nodad
ip -n {h} link set {DEVICE} up
ip -n {h} addr add {gateway}/64 dev {DEVICE} nodad
ip -n {o} link set cable up
ip -n {o} addr add {outside}/64 dev cable nodad
ip -n {o} route add {prefix}/64 via 2001:db8:6::1
ip -n {m} link set eth0 up
ip -n {m} addr add {own}/64 dev eth0 nodad
ip -n {m} route add default via {gateway}",
        h = host.0,
        o = out.0,
        m = machine.0,
        prefix = prefix6(),
    ));
    let direct = Ipv6 {
        prefix: PREFIX,
        outside: Ipv6Outside::Direct,
        card: Some("card".parse().expect("a card")),
        never: Vec::new(),
    };
    // The machine listens at a port a public port points at and at one
    // none points at; at a third nothing listens.
    let (public, listening, closed) = (8080, 8081, 8082);
    let published = BTreeSet::from([(own, maps::protocol::TCP, public)]);
    host.within(|| crate::outside::keep6(&direct, DEVICE, &published).expect("the table"));
    let _public =
        machine.within(|| std::net::TcpListener::bind((own, public)).expect("the machine listens"));
    let _listening = machine
        .within(|| std::net::TcpListener::bind((own, listening)).expect("the machine listens"));
    let dropped = || {
        let listed = host
            .within(|| nft(&["list", "chain", "ip6", "virtax-net", "forward"]))
            .expect("the chain is listed");
        let (_, count) = listed
            .split_once("counter packets ")
            .expect("the rule that drops counts");
        count
            .split(' ')
            .next()
            .and_then(|count| count.parse::<u64>().ok())
            .expect("a count")
    };
    // What the machine's port answers a segment out of nowhere with, and
    // how many packets the table dropped for it.
    let mut from = 40000_u16;
    let mut said = |port: u16, flags: u8| {
        from += 1;
        let before = dropped();
        let answer = out.within(|| answer_over_tcp((outside, from), (own, port), flags));
        (answer, dropped() - before)
    };
    // A segment with neither ACK nor RST is of no open flow. A closed port
    // would answer it with a reset and a listening one with nothing: it
    // reaches neither.
    for flags in [FIN, 0, FIN | PSH | URG, SYN] {
        for port in [listening, closed] {
            assert_eq!(said(port, flags), (None, 1), "{flags:#04x} to {port}");
        }
    }
    // One with RST passes, and neither answers it.
    for flags in [RST, RST | ACK] {
        for port in [listening, closed] {
            assert_eq!(said(port, flags), (None, 0), "{flags:#04x} to {port}");
        }
    }
    // One with ACK passes, and both answer it with a reset.
    for flags in [ACK, SYN | ACK, FIN | ACK] {
        for port in [listening, closed] {
            assert_eq!(said(port, flags), (Some(RST), 0), "{flags:#04x} to {port}");
        }
    }
    // A SYN alone opens a flow to the port a public port points at.
    assert_eq!(said(public, SYN), (Some(SYN | ACK), 0));

    // The machine opens a flow, and the host forgets it, as the host a
    // machine moves to never saw it: what the outside then sends in it
    // reaches the machine, and nothing of it is dropped.
    let listener =
        out.within(|| std::net::TcpListener::bind((outside, 9000)).expect("the outside listens"));
    let mut stream = machine
        .within(|| std::net::TcpStream::connect((outside, 9000)).expect("the machine connects"));
    let (mut peer, _) = listener.accept().expect("the machine's connection");
    let before = dropped();
    let forgotten = host
        .within(|| crate::conntrack::forget6(|address| address == own))
        .expect("forgotten");
    assert!(forgotten >= 1, "{forgotten}");
    std::io::Write::write_all(&mut peer, b"on").expect("the outside sends");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("a timeout");
    let mut taken = [0_u8; 2];
    std::io::Read::read_exact(&mut stream, &mut taken).expect("the machine takes it");
    assert_eq!(&taken, b"on");
    assert_eq!(dropped(), before);
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_machine_that_asked_for_a_router_is_advertised_to_until_its_address_is_another_machines() {
    isolated("ipv6-asked", |settings| {
        let settings = with_ipv6(&settings, Ipv6Outside::Nat, None);
        let mut network = Network::open(settings.clone()).expect("the network opens");
        let asked = Ipv4Addr::new(10, 0, 0, 2);
        let index = network
            .tap(&tap("vx-six-asked"), Scope::Cluster, asked)
            .expect("the tap");
        network
            .tap(
                &tap("vx-six-silent"),
                Scope::Cluster,
                Ipv4Addr::new(10, 0, 0, 3),
            )
            .expect("the tap of a machine that asks for no router");
        assert!(network.asked_for_a_router().expect("listed").is_empty());
        // As the program at a tap notes a device that asked: the one tapped
        // here, and one that is not.
        for address in [asked, Ipv4Addr::new(10, 0, 0, 9)] {
            table::<Address, u64>(&mut network.ebpf, names::ASKED6)
                .expect("the map")
                .insert(&address.octets(), &1, 0)
                .expect("noted");
        }
        assert_eq!(
            network.asked_for_a_router().expect("listed"),
            [(index, asked)]
        );
        let frame = crate::advertise::frame(
            maps::hardware(asked.octets()),
            GATEWAY.octets(),
            &v6::router_advertisement(&PREFIX, GATEWAY.octets(), 1450),
        );
        assert_eq!(
            network
                .due_to_the_machines(true)
                .expect("due")
                .advertisements,
            [(index, frame)]
        );
        // What a machine asked is kept over a start of the worker, and
        // while its address is its own: a wake asks nothing again.
        drop(network);
        let mut network = Network::open(settings).expect("the network opens again");
        network
            .apply(&owned_by("machine-a", asked))
            .expect("applied");
        network
            .apply(&routes_with_no_nets())
            .expect("applied with the machine away");
        network
            .apply(&owned_by("machine-a", asked))
            .expect("applied with the machine back");
        assert_eq!(
            network.asked_for_a_router().expect("listed"),
            [(index, asked)]
        );
        // Another machine with the address asks for itself.
        network
            .apply(&owned_by("machine-b", asked))
            .expect("applied with another machine at the address");
        assert!(network.asked_for_a_router().expect("listed").is_empty());
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_worker_with_no_ipv6_advertises_to_no_machine_whatever_an_earlier_run_noted() {
    isolated("ipv6-asked-off", |settings| {
        let mut network = Network::open(settings).expect("the network opens");
        let asked = Ipv4Addr::new(10, 0, 0, 2);
        network
            .tap(&tap("vx-six-was"), Scope::Cluster, asked)
            .expect("the tap");
        table::<Address, u64>(&mut network.ebpf, names::ASKED6)
            .expect("the map")
            .insert(&asked.octets(), &1, 0)
            .expect("noted");
        assert!(network.asked_for_a_router().expect("listed").is_empty());
        assert_eq!(
            network.due_to_the_machines(true).expect("due"),
            crate::Due6::default()
        );
        assert_eq!(network.ipv6_prefix(), None);
    });
}

/// What is due to the machines, in the order of their taps.
fn due(network: &mut Network, every: bool) -> crate::Due6 {
    let mut due = network.due_to_the_machines(every).expect("due");
    due.advertisements.sort();
    due.questions.sort();
    due
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_machine_the_programs_did_not_note_is_asked_for_its_address_and_advertised_to_once_they_did() {
    isolated("ipv6-round", |settings| {
        let settings = with_ipv6(&settings, Ipv6Outside::Nat, None);
        let mut network = Network::open(settings).expect("the network opens");
        let gateway = GATEWAY.octets();
        let advertisement = |to: Ipv4Addr| {
            crate::advertise::frame(
                maps::hardware(to.octets()),
                gateway,
                &v6::router_advertisement(&PREFIX, gateway, 1450),
            )
        };
        let question = |to: Ipv4Addr| crate::advertise::question(gateway, to.octets());
        let note = |network: &mut Network, address: Ipv4Addr| {
            table::<Address, u64>(&mut network.ebpf, names::ASKED6)
                .expect("the map")
                .insert(&address.octets(), &1, 0)
                .expect("noted");
        };
        let nothing = crate::Due6::default();

        // One machine that asked for a router here, one that came from
        // another worker and asked nothing, and a net of a connected
        // network, which has no IPv6.
        let asked = Ipv4Addr::new(10, 0, 0, 2);
        let came = Ipv4Addr::new(10, 0, 0, 3);
        let first = network
            .tap(&tap("vx-six-r1"), Scope::Cluster, asked)
            .expect("the tap");
        let second = network
            .tap(&tap("vx-six-r2"), Scope::Cluster, came)
            .expect("the tap");
        network
            .tap(&tap("vx-six-r3"), evpn(), Ipv4Addr::new(10, 0, 0, 4))
            .expect("the tap of a connected network's net");
        note(&mut network, asked);

        // The round: the advertisement to the one, the question to the
        // other, nothing to the third.
        let round = crate::Due6 {
            advertisements: vec![(first, advertisement(asked))],
            questions: vec![(second, question(came))],
        };
        assert_eq!(due(&mut network, true), round);
        assert_eq!(due(&mut network, false), nothing, "said, until the round");
        // The machine answers and the program at its tap notes it: its
        // advertisement follows the next time, once.
        note(&mut network, came);
        assert_eq!(
            due(&mut network, false),
            crate::Due6 {
                advertisements: vec![(second, advertisement(came))],
                questions: Vec::new(),
            }
        );
        assert_eq!(due(&mut network, false), nothing);

        // A machine that comes to this worker is asked the next time, with
        // no wait for the round; one that says nothing is not asked again
        // before it.
        let silent = Ipv4Addr::new(10, 0, 0, 5);
        let third = network
            .tap(&tap("vx-six-r4"), Scope::Cluster, silent)
            .expect("the tap");
        assert_eq!(
            due(&mut network, false),
            crate::Due6 {
                advertisements: Vec::new(),
                questions: vec![(third, question(silent))],
            }
        );
        assert_eq!(due(&mut network, false), nothing);

        // A machine that wakes here has its tap made anew: noted as it was,
        // it is said the advertisement the next time, which what it learned
        // before it slept may have run out without.
        network.untap(&tap("vx-six-r1")).expect("untapped");
        assert_eq!(due(&mut network, false), nothing);
        let woken = network
            .tap(&tap("vx-six-r5"), Scope::Cluster, asked)
            .expect("the tap made anew");
        assert_eq!(
            due(&mut network, false),
            crate::Due6 {
                advertisements: vec![(woken, advertisement(asked))],
                questions: Vec::new(),
            }
        );

        // A note that is gone (the address is another machine's now) has
        // the machine asked again.
        table::<Address, u64>(&mut network.ebpf, names::ASKED6)
            .expect("the map")
            .remove(&came.octets())
            .expect("forgotten");
        assert_eq!(
            due(&mut network, false),
            crate::Due6 {
                advertisements: Vec::new(),
                questions: vec![(second, question(came))],
            }
        );

        // And the round says to every machine what is due to it now.
        let mut questions = vec![(second, question(came)), (third, question(silent))];
        questions.sort();
        assert_eq!(
            due(&mut network, true),
            crate::Due6 {
                advertisements: vec![(woken, advertisement(asked))],
                questions,
            }
        );
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn an_address_answered_for_on_a_device_is_added_listed_and_removed() {
    isolated("ipv6-proxy", |_| {
        let mut netlink = Netlink::open().expect("a netlink socket");
        netlink.make_pair("vx-six-c", "vx-six-cp").expect("a card");
        let card = system::index("vx-six-c").expect("the card");
        let other = system::index("vx-six-cp").expect("the other end");
        assert_eq!(netlink.proxies6().expect("listed"), []);
        netlink.add_proxy6(card, machine6(2)).expect("answered for");
        netlink
            .add_proxy6(card, machine6(2))
            .expect("answered for already");
        netlink
            .add_proxy6(other, machine6(3))
            .expect("answered for");
        // One of the host's own making is not the worker's to list or let go.
        ip6(&["neigh", "add", "proxy", "2001:db8::7", "dev", "vx-six-c"]);
        let mut answered = netlink.proxies6().expect("listed");
        answered.sort();
        let mut wanted = [(card, machine6(2)), (other, machine6(3))];
        wanted.sort();
        assert_eq!(answered, wanted);
        let listed = ip6(&["neigh", "show", "proxy"]);
        assert!(
            listed.contains("fd5a:172b:1::aff:fe40:2 dev vx-six-c"),
            "{listed}"
        );
        netlink.remove_proxy6(card, machine6(2)).expect("let go");
        assert_eq!(netlink.proxies6().expect("listed"), [(other, machine6(3))]);
        let listed = ip6(&["neigh", "show", "proxy"]);
        assert!(listed.contains("2001:db8::7 dev vx-six-c"), "{listed}");
        assert!(!listed.contains("fd5a:172b:1::aff:fe40:2"), "{listed}");
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_machine_on_the_cards_link_is_routed_answered_for_and_said_to_be_here_until_it_leaves() {
    use crate::announce::tests::{heard, hearing};

    isolated("ipv6-direct", |settings| {
        let mut netlink = Netlink::open().expect("a netlink socket");
        netlink
            .make_pair("vx-six-d", "vx-six-dp")
            .expect("a card and its link");
        let card = system::index("vx-six-d").expect("the card");
        let link = system::index("vx-six-dp").expect("the link's other end");
        // The card sends from its address on the link at once, and takes
        // its router's advertisements as a card does that was never set up
        // to forward.
        for (name, value) in [("accept_dad", "0"), ("accept_ra", "1")] {
            std::fs::write(format!("/proc/sys/net/ipv6/conf/vx-six-d/{name}"), value)
                .expect("the card's setting");
        }
        netlink.set(card, Change::Up).expect("the card up");
        netlink.set(link, Change::Up).expect("the link up");
        let hearing = hearing(link);
        let settings = with_ipv6(&settings, Ipv6Outside::Direct, Some("vx-six-d"));
        let mut network = Network::open(settings.clone()).expect("the network opens");
        let device = system::index(DEVICE).expect("the device");
        // The card answers for the machines, which it does only while it
        // forwards, and goes on hearing its router as it did.
        assert_eq!(setting6("vx-six-d", "accept_ra"), "2");
        assert_eq!(setting6("vx-six-d", "forwarding"), "1");
        assert_eq!(setting6("vx-six-d", "proxy_ndp"), "1");
        assert_eq!(setting6("all", "proxy_ndp"), "1");
        assert_eq!(
            setting6("all", "forwarding"),
            "0",
            "the host's own, which the worker leaves"
        );
        assert_eq!(
            std::fs::read_to_string("/proc/sys/net/ipv6/neigh/vx-six-d/proxy_delay")
                .expect("the card's wait before it answers for another")
                .trim(),
            "0"
        );
        assert_eq!(network.netlink.routes6(device).expect("routes"), []);

        let first = tap("vx-six-dt");
        network
            .tap(&first, crate::Scope::Cluster, Ipv4Addr::new(10, 1, 2, 3))
            .expect("the tap");
        let mut given = routes(&first);
        network.apply(&given).expect("apply");
        // The machine here, and not the one on another worker.
        let machine = Ipv6Addr::from(v6::global(&PREFIX, [10, 1, 2, 3]));
        let gateway = Ipv6Addr::from(v6::global(&PREFIX, GATEWAY.octets()));
        let to_the_machine = Route6 {
            destination: machine,
            length: 128,
            mtu: Some(1450),
            source: Some(gateway),
        };
        assert_eq!(
            network.netlink.routes6(device).expect("routes"),
            [to_the_machine]
        );
        assert_eq!(
            network.netlink.proxies6().expect("answered for"),
            [(card, machine)]
        );
        let said = |hearing: &std::os::fd::OwnedFd| {
            let mut said = Vec::new();
            while let Some((bytes, hops, _)) = heard(hearing) {
                if bytes.first() == Some(&v6::kind::NEIGHBOUR_ADVERTISEMENT) {
                    said.push((bytes, hops));
                }
            }
            said
        };
        let hardware = network
            .netlink
            .hardware(card)
            .expect("read")
            .expect("the card's hardware address");
        let mut advertisement = vec![136, 0, 0, 0, 0x20, 0, 0, 0];
        advertisement.extend_from_slice(&machine.octets());
        advertisement.extend_from_slice(&[2, 1]);
        advertisement.extend_from_slice(&hardware);
        let once = said(&hearing);
        assert_eq!(once.len(), 1, "{once:02x?}");
        let (bytes, hops) = &once[0];
        assert_eq!(*hops, 255);
        assert_eq!(bytes[..2], advertisement[..2]);
        assert_eq!(bytes[4..], advertisement[4..]);
        // The outside opens flows to the machine's port a public port points
        // at, and nothing is translated.
        let listed = nft(&["-n", "list", "table", "ip6", "virtax-net"]).expect("the table");
        assert!(
            listed.contains("elements = { fd5a:172b:1::aff:fe01:203 . 6 . 8080 }"),
            "{listed}"
        );
        assert!(
            listed.contains("ip6 daddr . meta l4proto . th dport @published accept"),
            "{listed}"
        );
        assert!(!listed.contains("masquerade"), "{listed}");
        let written = network.ipv6_written().expect("written");
        assert!(crate::ipv6_holds(&written).expect("read back"), "{listed}");

        // An apply that changes nothing says nothing again, and one that
        // finds the route taken away puts it back and says so.
        network.apply(&given).expect("apply");
        assert_eq!(said(&hearing), []);
        network
            .netlink
            .remove_route6(device, machine, 128)
            .expect("taken away behind the worker");
        network.apply(&given).expect("apply");
        assert_eq!(
            network.netlink.routes6(device).expect("routes"),
            [to_the_machine]
        );
        assert_eq!(said(&hearing).len(), 1);

        // A worker that starts again keeps the machine on the link, and its
        // port open, before it is told which machines are here; told, it
        // says nothing of a machine that was here all along.
        drop(network);
        let mut network = Network::open(settings).expect("the network opens again");
        assert_eq!(
            network.netlink.routes6(device).expect("routes"),
            [to_the_machine]
        );
        assert_eq!(
            network.netlink.proxies6().expect("answered for"),
            [(card, machine)]
        );
        assert_eq!(network.ipv6_written().expect("written"), written);
        assert!(crate::ipv6_holds(&written).expect("read back"));
        network
            .tap(&first, crate::Scope::Cluster, Ipv4Addr::new(10, 1, 2, 3))
            .expect("the tap");
        network.apply(&given).expect("apply");
        assert_eq!(said(&hearing), []);

        // The machine moves to another worker: this one answers for it no
        // longer, at once, and lets nothing in to its port once the state
        // has it there.
        network
            .moved(
                crate::Scope::Cluster,
                Ipv4Addr::new(10, 1, 2, 3),
                &Place::On { worker: OTHER },
                Position(6),
            )
            .expect("moved");
        assert_eq!(network.netlink.routes6(device).expect("routes"), []);
        assert_eq!(network.netlink.proxies6().expect("answered for"), []);
        network.apply(&given).expect("the state has not caught up");
        assert_eq!(network.netlink.routes6(device).expect("routes"), []);
        assert_eq!(network.netlink.proxies6().expect("answered for"), []);
        given.nets[0].place = Place::On { worker: OTHER };
        given.nets[0].at = Position(6);
        network.apply(&given).expect("apply");
        let listed = nft(&["-n", "list", "table", "ip6", "virtax-net"]).expect("the table");
        assert!(!listed.contains("elements"), "{listed}");
        let written = network.ipv6_written().expect("written");
        assert!(crate::ipv6_holds(&written).expect("read back"), "{listed}");
        assert_eq!(said(&hearing), []);
    });
}

#[test]
#[ignore = "needs CAP_NET_ADMIN and CAP_BPF: ./check runs it with sudo"]
fn a_worker_that_translates_answers_for_no_machine_an_earlier_run_answered_for() {
    isolated("ipv6-direct-left", |settings| {
        let mut netlink = Netlink::open().expect("a netlink socket");
        netlink
            .make_pair("vx-six-e", "vx-six-ep")
            .expect("a card and its link");
        let card = system::index("vx-six-e").expect("the card");
        netlink.set(card, Change::Up).expect("the card up");
        let direct = with_ipv6(&settings, Ipv6Outside::Direct, Some("vx-six-e"));
        let mut network = Network::open(direct).expect("the network opens");
        let device = system::index(DEVICE).expect("the device");
        let first = tap("vx-six-et");
        network
            .tap(&first, crate::Scope::Cluster, Ipv4Addr::new(10, 1, 2, 3))
            .expect("the tap");
        network.apply(&routes(&first)).expect("apply");
        assert_eq!(network.netlink.proxies6().expect("answered for").len(), 1);
        drop(network);

        let nat = with_ipv6(&settings, Ipv6Outside::Nat, Some("vx-six-e"));
        let mut network = Network::open(nat).expect("the network opens again");
        assert_eq!(network.netlink.proxies6().expect("answered for"), []);
        assert_eq!(
            network.netlink.routes6(device).expect("routes"),
            [to_the_machines()]
        );
        let listed = nft(&["-n", "list", "table", "ip6", "virtax-net"]).expect("the table");
        assert!(!listed.contains("elements"), "{listed}");
        assert!(!listed.contains("@published"), "{listed}");
        assert!(listed.contains("masquerade"), "{listed}");
        drop(network);

        // And one given no prefix leaves none behind either.
        let direct = with_ipv6(&settings, Ipv6Outside::Direct, Some("vx-six-e"));
        let mut network = Network::open(direct).expect("the network opens");
        network
            .tap(&first, crate::Scope::Cluster, Ipv4Addr::new(10, 1, 2, 3))
            .expect("the tap");
        network.apply(&routes(&first)).expect("apply");
        assert_eq!(network.netlink.proxies6().expect("answered for").len(), 1);
        drop(network);
        let mut network = Network::open(settings).expect("the network opens with no prefix");
        assert_eq!(network.netlink.proxies6().expect("answered for"), []);
        assert_eq!(network.netlink.routes6(device).expect("routes"), []);
        assert!(nft(&["list", "table", "ip6", "virtax-net"]).is_err());
    });
}
