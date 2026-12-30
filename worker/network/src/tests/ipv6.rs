//! A worker given a prefix carries IPv6 for its machines beside IPv4, and
//! one given none, or whose kernel refuses a program for it, carries IPv4
//! as every build before did.

use virtax_network_maps::v6;

use super::*;
use crate::{Ipv6, Ipv6Outside};

const PREFIX: v6::Prefix = [0xfd, 0x5a, 0x17, 0x2b, 0, 1, 0, 0];

fn with_ipv6(settings: &Settings, outside: Ipv6Outside, card: Option<&str>) -> Settings {
    Settings {
        ipv6: Some(Ipv6 {
            prefix: PREFIX,
            outside,
            card: card.map(|card| card.parse().expect("a card")),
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

#[test]
fn direct_without_a_card_is_refused_before_anything_is_made() {
    let opened = Network::open(Settings {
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
        ipv6: Some(Ipv6 {
            prefix: PREFIX,
            outside: Ipv6Outside::Direct,
            card: None,
        }),
    });
    assert!(
        matches!(opened, Err(Error::NoCardForDirect)),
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
