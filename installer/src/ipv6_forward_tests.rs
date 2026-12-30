//! The host of a worker whose machines have IPv6 is made to forward IPv6, now and after a restart, by the file that
//! keeps its IPv4 forwarding; a card by which the kernel took a default route from a router's advertisement is first
//! set to go on taking them, and a host whose worker has no prefix, or that forwards IPv6 already, is left as it is.

use std::path::Path;
use std::process::Command;

use tempfile::TempDir;

const INSTALL_NODE: &str = include_str!("../node/install-node.sh");

fn function(name: &str) -> &'static str {
    crate::up::install_node_function(name).unwrap_or_else(|| panic!("install-node.sh has {name}"))
}

/// Runs `calls` of install-node.sh's own under `root`, where `ip` answers the one question the script asks of the
/// host's IPv6 default routes with the file `routes`: what they said.
fn run(root: &Path, calls: &str) -> String {
    let output = Command::new("bash")
        .arg("-c")
        .arg(format!(
            "set -euo pipefail\nsay() {{ printf '%s\\n' \"$*\"; }}\nforward_root={root}\nip() {{ [ \"$*\" = '-6 -o route show default' ] && cat {root}/routes; }}\n{}\n{}\n{}\n{}\n{}\n{calls}",
            function("put_whole"),
            function("put_text"),
            function("keep_forwarding"),
            function("ensure_forwarding"),
            function("ensure_ipv6_forwarding"),
            root = root.display(),
        ))
        .output()
        .expect("bash runs");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

fn ensure(root: &Path) -> String {
    run(root, "ensure_ipv6_forwarding")
}

const WITH_A_PREFIX: &str = "--outside eth0 --ipv6-prefix fd5a:172b:1::/64";

/// A host that does not forward IPv6, its worker given `arguments`, its cards each with what the kernel takes of
/// advertisements on it, and its IPv6 default routes as `ip -6 -o route show default` prints them.
fn host(arguments: &str, cards: &[(&str, &str)], routes: &str) -> TempDir {
    let root = TempDir::new().expect("a root");
    let write = |path: &str, text: &str| {
        let path = root.path().join(path);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("the directory");
        std::fs::write(path, text).expect("the file");
    };
    write(
        "etc/virtax/worker.env",
        &format!("VIRTAX_WORKER_ARGS=\"{arguments}\"\n"),
    );
    write("proc/sys/net/ipv4/ip_forward", "1\n");
    write("proc/sys/net/ipv6/conf/all/forwarding", "0\n");
    for (card, accepts) in cards {
        write(
            &format!("proc/sys/net/ipv6/conf/{card}/accept_ra"),
            &format!("{accepts}\n"),
        );
    }
    write("routes", routes);
    root
}

fn read(root: &Path, path: &str) -> String {
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|error| panic!("{path}: {error}"))
}

const FILE: &str = "etc/sysctl.d/60-virtax-forward.conf";
const FORWARDING: &str = "proc/sys/net/ipv6/conf/all/forwarding";
const TURNED_ON: &str = "this host did not forward IPv6 packets: forwarding turned on (net.ipv6.conf.all.forwarding = 1), and kept across a restart by /etc/sysctl.d/60-virtax-forward.conf";

#[test]
fn a_host_whose_worker_has_no_prefix_is_not_touched() {
    for arguments in [
        "--outside eth0",
        "",
        "--scratch /mnt/--ipv6-prefix --outside eth0",
    ] {
        let root = host(
            arguments,
            &[("eth0", "1")],
            "default via fe80::1 dev eth0 proto ra metric 1024 expires 1711sec hoplimit 64 pref medium\n",
        );
        assert_eq!(ensure(root.path()), "", "{arguments:?}");
        assert_eq!(read(root.path(), FORWARDING), "0\n");
        assert_eq!(
            read(root.path(), "proc/sys/net/ipv6/conf/eth0/accept_ra"),
            "1\n"
        );
        assert!(
            !root.path().join("etc/sysctl.d").exists(),
            "nothing is made"
        );
    }
    let no_worker = TempDir::new().expect("a root");
    assert_eq!(ensure(no_worker.path()), "", "no arguments at all");
}

#[test]
fn a_host_that_does_not_forward_ipv6_is_made_to_now_and_after_a_restart_and_a_second_run_changes_nothing()
 {
    let root = host(WITH_A_PREFIX, &[("eth0", "1")], "");
    assert_eq!(ensure(root.path()), TURNED_ON);
    let file = root.path().join(FILE);
    assert_eq!(
        read(root.path(), FILE),
        "net.ipv6.conf.all.forwarding = 1\n"
    );
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&file)
            .expect("the file")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(read(root.path(), FORWARDING), "1\n");
    assert_eq!(
        read(root.path(), "proc/sys/net/ipv6/conf/eth0/accept_ra"),
        "1\n",
        "a card with no default route from an advertisement is as it was"
    );
    let written = std::fs::metadata(&file)
        .expect("the file")
        .modified()
        .expect("a time");
    assert_eq!(
        ensure(root.path()),
        "this host forwards IPv6 packets already: left as it is"
    );
    assert_eq!(
        std::fs::metadata(&file)
            .expect("the file")
            .modified()
            .expect("a time"),
        written,
        "a second run changes nothing"
    );
}

#[test]
fn a_host_that_forwards_ipv6_already_is_left_as_it_is_with_no_file_written() {
    let root = host(
        WITH_A_PREFIX,
        &[("eth0", "1")],
        "default via fe80::1 dev eth0 proto ra metric 1024 expires 1711sec hoplimit 64 pref medium\n",
    );
    std::fs::write(root.path().join(FORWARDING), "1\n").expect("forwarding");
    assert_eq!(
        ensure(root.path()),
        "this host forwards IPv6 packets already: left as it is"
    );
    assert!(
        !root.path().join("etc/sysctl.d").exists(),
        "nothing is made"
    );
    assert_eq!(
        read(root.path(), "proc/sys/net/ipv6/conf/eth0/accept_ra"),
        "1\n"
    );
}

/// The kernel's own default routes from advertisements are kept: each card of one goes on taking them, in the file
/// before the line that turns forwarding on, as it is set before forwarding is turned on now. A route with several
/// routers names its cards after its first line, which `ip -o` joins to it.
#[test]
fn a_card_the_kernel_took_a_default_route_from_an_advertisement_by_goes_on_taking_them() {
    let root = host(
        WITH_A_PREFIX,
        &[
            ("eth0", "1"),
            ("bond0.12", "1"),
            ("eth2", "1"),
            ("eth3", "2"),
        ],
        "default via fe80::1 dev eth0 proto ra metric 1024 expires 1711sec hoplimit 64 pref medium\n\
         default proto ra metric 2048 expires 1700sec pref medium\\\tnexthop via fe80::2 dev bond0.12 weight 1 \\\tnexthop via fe80::3 dev eth0 weight 1 \n\
         default via 2001:db8::1 dev eth2 proto static metric 10 pref medium\n\
         default via fe80::4 dev eth3 proto ra metric 4096 expires 900sec pref medium\n",
    );
    assert_eq!(
        ensure(root.path()),
        format!(
            "{TURNED_ON}\nthe kernel took this host's default route over IPv6 by bond0.12 eth0 from a router's advertisement, and a kernel that forwards takes none unless the card is set to: set there to go on taking them (accept_ra = 2) before forwarding was turned on, and kept by the same file"
        )
    );
    assert_eq!(
        read(root.path(), FILE),
        "net/ipv6/conf/bond0.12/accept_ra = 2\nnet/ipv6/conf/eth0/accept_ra = 2\nnet.ipv6.conf.all.forwarding = 1\n"
    );
    for (card, accepts) in [
        ("eth0", "2\n"),
        ("bond0.12", "2\n"),
        ("eth2", "1\n"),
        ("eth3", "2\n"),
    ] {
        assert_eq!(
            read(
                root.path(),
                &format!("proc/sys/net/ipv6/conf/{card}/accept_ra")
            ),
            accepts,
            "{card}"
        );
    }
    assert_eq!(read(root.path(), FORWARDING), "1\n");
    let function = function("ensure_ipv6_forwarding");
    let card = function
        .find(">\"$proc/$card/accept_ra\"")
        .expect("the card is set");
    let all = function
        .find(">\"$proc/all/forwarding\"")
        .expect("forwarding is turned on");
    assert!(
        card < all,
        "the card first: the kernel drops the route as forwarding turns on"
    );
}

/// A default route that systemd-networkd or NetworkManager took from an advertisement is theirs: the kernel takes
/// none on the card, nothing of the card is changed, and the host is told whose setting it is.
#[test]
fn a_card_whose_advertisements_a_program_of_the_host_s_takes_is_not_touched_and_is_said() {
    let root = host(
        WITH_A_PREFIX,
        &[("enp0s2", "0")],
        "default via fe80::2 dev enp0s2 proto ra metric 100 expires 1795sec mtu 1500 pref medium\n",
    );
    assert_eq!(
        ensure(root.path()),
        format!(
            "{TURNED_ON}\na default route over IPv6 by enp0s2 is from a router's advertisement that a program of the host's took, not the kernel (accept_ra = 0 there): nothing of the card is changed, and whether that program goes on taking them on a host that forwards is its own setting (for systemd-networkd, IPv6AcceptRA=)"
        )
    );
    assert_eq!(
        read(root.path(), FILE),
        "net.ipv6.conf.all.forwarding = 1\n"
    );
    assert_eq!(
        read(root.path(), "proc/sys/net/ipv6/conf/enp0s2/accept_ra"),
        "0\n"
    );
}

/// The file keeps both families' settings, whichever was written first: the one written later takes nothing of
/// the other's out.
#[test]
fn the_ipv4_setting_and_the_ipv6_ones_stand_in_the_file_together() {
    let routes = "default via fe80::1 dev eth0 proto ra metric 1024 expires 1711sec hoplimit 64 pref medium\n";
    let root = host(WITH_A_PREFIX, &[("eth0", "1")], routes);
    std::fs::write(root.path().join("proc/sys/net/ipv4/ip_forward"), "0\n").expect("ip_forward");
    run(root.path(), "ensure_forwarding\nensure_ipv6_forwarding");
    assert_eq!(
        read(root.path(), FILE),
        "net.ipv4.ip_forward = 1\nnet/ipv6/conf/eth0/accept_ra = 2\nnet.ipv6.conf.all.forwarding = 1\n"
    );

    let root = host(WITH_A_PREFIX, &[("eth0", "1")], routes);
    ensure(root.path());
    std::fs::write(root.path().join("proc/sys/net/ipv4/ip_forward"), "0\n").expect("ip_forward");
    run(root.path(), "ensure_forwarding\nensure_ipv6_forwarding");
    assert_eq!(
        read(root.path(), FILE),
        "net/ipv6/conf/eth0/accept_ra = 2\nnet.ipv6.conf.all.forwarding = 1\nnet.ipv4.ip_forward = 1\n",
        "IPv4 forwarding found off later is kept after what the file held"
    );
}

#[test]
fn a_host_whose_kernel_has_no_ipv6_is_said_and_nothing_is_written() {
    let root = host(WITH_A_PREFIX, &[], "");
    std::fs::remove_dir_all(root.path().join("proc/sys/net/ipv6")).expect("no IPv6");
    assert_eq!(
        ensure(root.path()),
        "this host's kernel has no IPv6 (no /proc/sys/net/ipv6/conf): nothing is turned on, and the worker's machines have no IPv6 on it"
    );
    assert!(
        !root.path().join("etc/sysctl.d").exists(),
        "nothing is made"
    );
}

/// Only the worker's part makes its host forward IPv6, after it forwards IPv4 and before any service starts.
#[test]
fn only_a_worker_makes_its_host_forward_ipv6_and_before_it_starts() {
    let calls: Vec<usize> = INSTALL_NODE
        .match_indices("\n    ensure_ipv6_forwarding\n")
        .map(|(at, _)| at)
        .collect();
    assert_eq!(calls.len(), 1, "one call, in the worker's part");
    let worker = INSTALL_NODE
        .find("if [ \"$role\" = \"worker\" ]; then\n    put_text /etc/modules-load.d")
        .expect("the worker's part");
    let ingress = INSTALL_NODE
        .find("if [ \"$role\" = \"ingress\" ]; then\n    ensure_bpffs")
        .expect("the ingress node's part");
    let forwards = INSTALL_NODE[worker..]
        .find("\n    ensure_forwarding\n")
        .expect("the worker's part forwards IPv4")
        + worker;
    assert!(worker < forwards && forwards < calls[0] && calls[0] < ingress);
}
