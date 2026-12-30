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
    \tchain out { type nat hook postrouting priority srcnat; policy accept; }\n\
    \tchain forward { type filter hook forward priority filter; policy accept; }\n\
    }\n\
    flush chain ip6 virtax-net out\n\
    flush chain ip6 virtax-net forward\n";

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
    };
    assert_eq!(
        written_by(made.path(), || crate::outside::keep6(&nat, DEVICE)),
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
        written_by(made.path(), || crate::outside::keep6(&cardless, DEVICE)),
        format!("{TABLE_BEGINS}{ANSWERS_ALONE}")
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
    };
    let held = |listed: Option<&str>| {
        let path = made.path().join("listed");
        match listed {
            Some(listed) => std::fs::write(&path, listed).expect("listed"),
            None => drop(std::fs::remove_file(&path)),
        }
        (0..50)
            .find_map(|_| match crate::outside::holds6(&nat, DEVICE) {
                Ok(held) => Some(held),
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(20));
                    None
                }
            })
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
        assert_eq!(network.advertisements_due().expect("due"), [(index, frame)]);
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
        assert!(network.advertisements_due().expect("due").is_empty());
        assert_eq!(network.ipv6_prefix(), None);
    });
}
