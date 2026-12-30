//! What the programs that carry IPv6 decide, one frame at a time: each test gives one of them a frame through the
//! kernel's test runner and reads its action, its trace and the frame it left. The addresses are made as a guest makes
//! them, and each answer is compared byte for byte with the one the worker's own builders make.

use std::ffi::CString;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::ffi::OsStrExt;
use std::process::Command;

use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, HashMap, MapData};
use aya::programs::SchedClassifier;
use aya::{Ebpf, EbpfLoader, Pod};
use tempfile::TempDir;
use virtax_network_maps::v6::{self, Address6, Prefix, kind};
use virtax_network_maps::{
    Address, Block, Config, Config6, Egress, Hardware, Host, MOST_NAME_SERVERS, MOST_RULES, Net,
    Rule, Scoped, Tap, Trace, flags, flags6, hardware, host, names, place, protocol, reason,
    verdict, wrapped,
};

// The TC actions of linux/pkt_cls.h, and TCX_NEXT of linux/bpf.h: on to the next program of the hook.
const NEXT: i32 = -1;
const DROPPED: i32 = 2;
const REDIRECTED: i32 = 7;

// BPF_PROG_TEST_RUN in the bpf command enum of linux/bpf.h.
const TEST_RUN: libc::c_long = 10;

const LOOPBACK: u32 = 1;
const NEIGHBOURS_TAP: u32 = 42;
const OTHER_NETWORK_TAP: u32 = 43;
const TUNNEL: u32 = 99;
const DEVICE: u32 = 98;
const CARD: u32 = 97;
const OTHER_CARD: u32 = 96;

const PREFIX: Prefix = [0xfd, 0x5a, 0x17, 0x2b, 0x00, 0x01, 0x00, 0x00];
const MTU: u16 = 1450;

const GATEWAY: Address = [10, 64, 0, 1];
const THIS_HOST: Address = [192, 168, 0, 10];
const OTHER_WORKER: Address = [192, 168, 0, 11];
const NEW_WORKER: Address = [192, 168, 0, 12];
const INGRESS: Address = [192, 168, 0, 20];

const SENDER: Address = [10, 64, 0, 2];
const NEIGHBOUR: Address = [10, 64, 0, 3];
const REMOTE: Address = [10, 64, 0, 4];
const MOVED: Address = [10, 64, 0, 5];
const FOREIGN: Address = [10, 64, 1, 2];
const FOREIGN_REMOTE: Address = [10, 64, 1, 3];
const NOBODY: Address = [10, 64, 9, 9];

const NETWORK: u64 = 1;
const OTHER_NETWORK: u64 = 2;

/// What the worker tells every program, with tracing on: each says in the
/// trace what it did with a frame, and takes what a test says the tunnel
/// said of one.
const TRACED: Config = Config {
    gateway: GATEWAY,
    mask: [255, 192, 0, 0],
    this: THIS_HOST,
    underlay: THIS_HOST,
    tunnel: TUNNEL,
    device: DEVICE,
    mtu: MTU,
    servers: 0,
    flags: flags::TRACE,
    name_servers: [[0; 4]; MOST_NAME_SERVERS],
};

/// What a worker given the prefix and an outside card tells the programs.
const ON: Config6 = Config6 {
    prefix: PREFIX,
    outside: CARD,
    flags: flags6::ON,
    advertisement: v6::router_advertisement(&PREFIX, GATEWAY, MTU),
};

const UNTOUCHED: Trace = Trace {
    action: u32::MAX,
    ifindex: u32::MAX,
    remote: [0xff; 4],
    wrapped: u32::MAX,
    reason: u32::MAX,
    ingress: [0xff; 4],
};

#[derive(Clone, Copy)]
enum Program {
    AtTheMachine,
    FromThisHost,
    FromOtherHosts,
}

impl Program {
    const ALL: [Self; 3] = [Self::AtTheMachine, Self::FromThisHost, Self::FromOtherHosts];

    fn name(self) -> &'static str {
        match self {
            Self::AtTheMachine => "at_the_machine_v6",
            Self::FromThisHost => "from_this_host_v6",
            Self::FromOtherHosts => "from_other_hosts_v6",
        }
    }
}

struct Pins {
    directory: TempDir,
}

impl Pins {
    fn mount() -> Self {
        let directory = tempfile::tempdir().expect("a directory for the pins");
        let path = CString::new(directory.path().as_os_str().as_bytes()).expect("a path");
        // SAFETY: every argument is a NUL-terminated string that outlives the call.
        let mounted = unsafe {
            libc::mount(
                c"bpf".as_ptr(),
                path.as_ptr(),
                c"bpf".as_ptr(),
                0,
                std::ptr::null(),
            )
        };
        assert_eq!(
            mounted,
            0,
            "mounting a bpf filesystem for the pins: {}",
            std::io::Error::last_os_error()
        );
        Self { directory }
    }
}

impl Drop for Pins {
    fn drop(&mut self) {
        let path = CString::new(self.directory.path().as_os_str().as_bytes()).expect("a path");
        // SAFETY: the path is a NUL-terminated string that outlives the call.
        unsafe { libc::umount2(path.as_ptr(), libc::MNT_DETACH) };
    }
}

#[repr(C)]
#[derive(Default)]
struct SkBuff {
    before_ifindex: [u32; 10],
    ifindex: u32,
    tc_index: u32,
    cb: [u32; 5],
    after_cb: [u32; 31],
}

#[repr(C)]
#[derive(Default)]
struct TestRun {
    program: u32,
    retval: u32,
    size_in: u32,
    size_out: u32,
    data_in: u64,
    data_out: u64,
    repeat: u32,
    duration: u32,
    context_size_in: u32,
    context_size_out: u32,
    context_in: u64,
    context_out: u64,
    flags: u32,
    cpu: u32,
    batch_size: u32,
    pad: u32,
}

struct Run {
    action: i32,
    packet: Vec<u8>,
    trace: Trace,
}

struct Kernel {
    ebpf: Ebpf,
    _pins: Pins,
}

impl Kernel {
    /// The three programs loaded with the maps filled and IPv6 on, in a
    /// network namespace of this thread's own, where the device the
    /// machines' traffic enters the host by is [`DEVICE`] and the host
    /// forwards. Its outside card is [`CARD`], whose own link is
    /// `2001:db8:c::/64` and whose router there takes everything else, but
    /// for `2001:db8:d::/48`, which leaves by [`OTHER_CARD`]: what a machine
    /// sends to the outside is looked up in the host's real routes.
    fn new() -> Self {
        // SAFETY: unshare has no memory preconditions; it moves only this thread into a network namespace of its own.
        let unshared = unsafe { libc::unshare(libc::CLONE_NEWNET) };
        assert_eq!(
            unshared,
            0,
            "a network namespace: {}",
            std::io::Error::last_os_error()
        );
        host(&format!(
            "ip link set lo up
            ip link add machines0 index {DEVICE} type dummy
            ip link set machines0 up
            ip link add card0 index {CARD} type veth peer name card0-far
            ip link set card0 up
            ip link set card0-far up
            ip -6 address add 2001:db8:c::1/64 dev card0 nodad
            ip -6 route add default via 2001:db8:c::fe dev card0
            ip link add other0 index {OTHER_CARD} type dummy
            ip link set other0 up
            ip -6 address add 2001:db8:e::1/64 dev other0 nodad
            ip -6 route add 2001:db8:d::/48 via 2001:db8:e::fe dev other0
            echo 1 > /proc/sys/net/ipv6/conf/all/forwarding"
        ));
        for route in [
            "local 2001:db8:c::1",
            "local 2001:db8:e::1",
            "anycast 2001:db8:c::",
        ] {
            the_host_takes(route);
        }
        let pins = Pins::mount();
        let mut ebpf = EbpfLoader::new()
            .default_map_pin_directory(pins.directory.path())
            .load(virtax_network::programs())
            .expect("the programs load");
        for program in Program::ALL {
            let classifier: &mut SchedClassifier = ebpf
                .program_mut(program.name())
                .expect("the program is in the object")
                .try_into()
                .expect("the program is a classifier");
            classifier.load().expect("the verifier accepts the program");
        }
        let mut kernel = Self { ebpf, _pins: pins };
        kernel.fill();
        kernel
    }

    fn fill(&mut self) {
        self.config(&TRACED);
        self.ipv6(&ON);

        let mut taps = self.hash::<u32, Tap>(names::TAPS);
        for (ifindex, address) in [
            (LOOPBACK, SENDER),
            (NEIGHBOURS_TAP, NEIGHBOUR),
            (OTHER_NETWORK_TAP, FOREIGN),
        ] {
            taps.insert(&ifindex, &Tap { address }, 0).expect("tap");
        }

        let mut nets = self.hash::<Address, Net>(names::NETS);
        for (address, net) in [
            (SENDER, here(NETWORK, LOOPBACK)),
            (NEIGHBOUR, here(NETWORK, NEIGHBOURS_TAP)),
            (REMOTE, there(NETWORK, OTHER_WORKER)),
            (MOVED, there(NETWORK, NEW_WORKER)),
            (FOREIGN, here(OTHER_NETWORK, OTHER_NETWORK_TAP)),
            (FOREIGN_REMOTE, there(OTHER_NETWORK, OTHER_WORKER)),
        ] {
            nets.insert(&address, &net, 0).expect("net");
        }
        let mut everything = rules(&[]);
        everything.verdict = verdict::EVERYTHING;
        for address in [SENDER, NEIGHBOUR, REMOTE, MOVED, FOREIGN, FOREIGN_REMOTE] {
            self.egress(address, everything);
        }

        let hosts = [
            (THIS_HOST, host::THIS),
            (OTHER_WORKER, host::WORKER),
            (NEW_WORKER, host::WORKER),
            (INGRESS, host::INGRESS),
        ];
        for map in [names::HOSTS, names::UNDERLAYS] {
            let mut known = self.hash::<Address, Host>(map);
            for (address, kind) in hosts {
                let entry = Host {
                    underlay: address,
                    kind,
                    _pad: [0; 3],
                };
                known.insert(&address, &entry, 0).expect("host");
            }
        }
    }

    fn hash<K: Pod, V: Pod>(&mut self, name: &str) -> HashMap<&mut MapData, K, V> {
        HashMap::try_from(self.ebpf.map_mut(name).expect("the map is in the object"))
            .expect("the map is a hash")
    }

    fn array<V: Pod>(&mut self, name: &str) -> Array<&mut MapData, V> {
        Array::try_from(self.ebpf.map_mut(name).expect("the map is in the object"))
            .expect("the map is an array")
    }

    fn config(&mut self, config: &Config) {
        self.array(names::CONFIG).set(0, config, 0).expect("config");
    }

    /// Tells the programs that carry IPv6 `config6`.
    fn ipv6(&mut self, config6: &Config6) {
        self.array(names::CONFIG6)
            .set(0, config6, 0)
            .expect("the IPv6 config");
    }

    fn egress(&mut self, address: Address, egress: Egress) {
        self.hash::<Address, Egress>(names::EGRESS)
            .insert(&address, &egress, 0)
            .expect("egress");
    }

    /// Names `prefix` (`2001:db8:b::/48`) as one no machine reaches by way
    /// of the outside, as the worker does.
    fn never(&mut self, prefix: &str) {
        let (address, length) = prefix.split_once('/').expect("a prefix and its length");
        self.never_under(&self::address(address), length.parse().expect("a length"));
    }

    fn never_under(&mut self, address: &Address6, length: u8) {
        let map = self
            .ebpf
            .map_mut(names::NEVER6)
            .expect("the map is in the object");
        let mut prefixes: LpmTrie<&mut MapData, Address6, u8> =
            LpmTrie::try_from(map).expect("the map is a trie");
        prefixes
            .insert(&Key::new(u32::from(length), *address), &1, 0)
            .expect("a prefix never reached");
    }

    /// The net at `address` as it is before the worker wrote what it lets
    /// out.
    fn no_egress_yet(&mut self, address: Address) {
        self.hash::<Address, Egress>(names::EGRESS)
            .remove(&address)
            .expect("egress");
    }

    fn counted(&mut self, why: u32) -> u64 {
        let counts = aya::maps::PerCpuArray::<_, u64>::try_from(
            self.ebpf.map(names::DROPS).expect("the drops' counts"),
        )
        .expect("per processor");
        counts.get(&why, 0).expect("the count").iter().sum()
    }

    fn counts(&mut self) -> Vec<u64> {
        (0..reason::MOST).map(|why| self.counted(why)).collect()
    }

    fn seen(&mut self, address: Address) -> Option<u64> {
        self.hash::<Address, u64>(names::SEEN).get(&address, 0).ok()
    }

    /// When the device at `address` last asked for a router, if it did.
    fn asked(&mut self, address: Address) -> Option<u64> {
        self.hash::<Address, u64>(names::ASKED6)
            .get(&address, 0)
            .ok()
    }

    fn sent_by_the_machine(&mut self, packet: &[u8]) -> Run {
        self.run(Program::AtTheMachine, packet, &from(LOOPBACK))
    }

    fn sent_by_this_host(&mut self, packet: &[u8]) -> Run {
        self.run(Program::FromThisHost, packet, &SkBuff::default())
    }

    fn sent_by_another_host(&mut self, packet: &[u8], wrapper: Address, wrapping: u32) -> Run {
        let mut context = SkBuff::default();
        context.cb[0] = u32::from_be_bytes(wrapper);
        context.cb[1] = wrapping;
        self.run(Program::FromOtherHosts, packet, &context)
    }

    fn run(&mut self, program: Program, packet: &[u8], context: &SkBuff) -> Run {
        self.tried(program, packet, context)
            .unwrap_or_else(|error| panic!("BPF_PROG_TEST_RUN: {error}"))
    }

    /// [`Kernel::run`], or why the kernel's test runner would not take the
    /// frame at all: some refuse one too short for the header its EtherType
    /// names, which a tap may still carry.
    fn tried(
        &mut self,
        program: Program,
        packet: &[u8],
        context: &SkBuff,
    ) -> Result<Run, std::io::Error> {
        self.array(names::TRACE)
            .set(0, &UNTOUCHED, 0)
            .expect("trace");
        let classifier: &SchedClassifier = self
            .ebpf
            .program(program.name())
            .expect("the program is in the object")
            .try_into()
            .expect("the program is a classifier");
        let fd = classifier
            .fd()
            .expect("the program is loaded")
            .as_fd()
            .as_raw_fd();
        let mut out = vec![0u8; 4096];
        let mut attr = TestRun {
            program: u32::try_from(fd).expect("a descriptor"),
            size_in: u32::try_from(packet.len()).expect("a packet size"),
            size_out: u32::try_from(out.len()).expect("a buffer size"),
            data_in: packet.as_ptr() as u64,
            data_out: out.as_mut_ptr() as u64,
            repeat: 1,
            context_size_in: u32::try_from(size_of::<SkBuff>()).expect("a context size"),
            context_in: (&raw const *context) as u64,
            ..TestRun::default()
        };
        // SAFETY: attr is a BPF_PROG_TEST_RUN request whose pointers address live buffers of the sizes it gives.
        let ran =
            unsafe { libc::syscall(libc::SYS_bpf, TEST_RUN, &raw mut attr, size_of::<TestRun>()) };
        if ran != 0 {
            return Err(std::io::Error::last_os_error());
        }
        out.truncate(usize::try_from(attr.size_out).expect("a packet size"));
        let trace = self.array::<Trace>(names::TRACE).get(&0, 0).expect("trace");
        Ok(Run {
            // The kernel hands the program's i32 back as a u32: TCX_NEXT is all ones.
            action: attr.retval.cast_signed(),
            packet: out,
            trace,
        })
    }
}

/// Runs `script` in this thread's network namespace.
fn host(script: &str) {
    let status = Command::new("sh")
        .args(["-e", "-c", script])
        .status()
        .expect("sh runs");
    assert!(status.success(), "setting up the host: {script}");
}

/// Waits for `route` among those the host takes packets for itself by. The
/// kernel gives an address its route some time after the address itself,
/// once the address's device is seen to have a link, and until then the
/// address is a neighbour's like any other of its link.
fn the_host_takes(route: &str) {
    host(&format!(
        "for _ in $(seq 1000); do
            if ip -6 route show table local | grep -q '^{route} '; then exit 0; fi
            sleep 0.01
        done
        exit 1"
    ));
}

/// The context of a frame that arrives at the device `ifindex`.
fn from(ifindex: u32) -> SkBuff {
    SkBuff {
        ifindex,
        ..SkBuff::default()
    }
}

fn here(network: u64, tap: u32) -> Net {
    Net {
        network,
        at: 1,
        place: tap,
        kind: place::HERE,
        moved: 0,
        _pad: [0; 2],
    }
}

fn there(network: u64, worker: Address) -> Net {
    Net {
        network,
        at: 1,
        place: u32::from_ne_bytes(worker),
        kind: place::THERE,
        moved: 0,
        _pad: [0; 2],
    }
}

fn rule(allow: bool, block: (Address, u8), protocol: u8, ports: (u16, u16)) -> Rule {
    let mask = u32::MAX
        .checked_shl(32 - u32::from(block.1))
        .unwrap_or(0)
        .to_be_bytes();
    Rule {
        block: Block {
            address: block.0,
            mask,
        },
        first: ports.0,
        last: ports.1,
        protocol,
        allow: u8::from(allow),
        _pad: [0; 2],
    }
}

fn rules(list: &[Rule]) -> Egress {
    let empty = rule(false, ([0; 4], 0), protocol::ANY, (0, 0));
    let mut rules = [empty; MOST_RULES];
    rules[..list.len()].copy_from_slice(list);
    Egress {
        verdict: verdict::RULES,
        count: u8::try_from(list.len()).expect("a rule count"),
        _pad: [0; 2],
        rules,
    }
}

const ETHERNET_IPV4: u16 = 0x0800;
const ETHERNET_ARP: u16 = 0x0806;
const ETHERNET_IPV6: u16 = 0x86dd;

const ETHERNET: usize = 14;
/// Where an IPv6 packet's hop limit is in its frame.
const HOP_LIMIT: usize = ETHERNET + 7;
/// Where what an IPv6 packet carries starts in its frame.
const CARRIED: usize = ETHERNET + 40;

const HOP_BY_HOP: u8 = 0;
const NO_NEXT_HEADER: u8 = 59;

fn frame(destination: Hardware, source: Hardware, kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(ETHERNET + payload.len());
    frame.extend_from_slice(&destination);
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&kind.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn ipv6(
    source: Address6,
    destination: Address6,
    next: u8,
    hop_limit: u8,
    payload: &[u8],
) -> Vec<u8> {
    let length = u16::try_from(payload.len()).expect("a packet size");
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&[next, hop_limit]);
    packet.extend_from_slice(&source);
    packet.extend_from_slice(&destination);
    packet.extend_from_slice(payload);
    packet
}

/// The Internet checksum's sum of `bytes`, not yet folded.
fn sum(bytes: &[u8]) -> u32 {
    bytes
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum()
}

/// The checksum of the ICMPv6 `message` between two addresses as RFC 4443
/// has it, over the addresses, the message's length, ICMPv6's number and the
/// message: written here apart from the builders the programs use, so that a
/// builder's mistake is not made twice. Over a message that carries its
/// checksum it is zero.
fn checksum(source: &Address6, destination: &Address6, message: &[u8]) -> u16 {
    let length = u32::try_from(message.len()).expect("a message size");
    let mut total = sum(source) + sum(destination) + sum(&length.to_be_bytes());
    total += u32::from(v6::ICMP6) + sum(message);
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    !u16::try_from(total).expect("folded")
}

/// Whether the ICMPv6 message of `frame`, right after its IPv6 header,
/// carries the right checksum.
fn checksum_holds(frame: &[u8]) -> bool {
    let source: Address6 = frame[ETHERNET + 8..ETHERNET + 24]
        .try_into()
        .expect("an address");
    let destination: Address6 = frame[ETHERNET + 24..CARRIED]
        .try_into()
        .expect("an address");
    checksum(&source, &destination, &frame[CARRIED..]) == 0
}

fn icmp6(source: &Address6, destination: &Address6, kind: u8, code: u8, rest: &[u8]) -> Vec<u8> {
    let mut message = vec![kind, code, 0, 0];
    message.extend_from_slice(rest);
    let checksum = checksum(source, destination, &message);
    message[2..4].copy_from_slice(&checksum.to_be_bytes());
    message
}

fn echo(source: &Address6, destination: &Address6, kind: u8) -> Vec<u8> {
    icmp6(
        source,
        destination,
        kind,
        0,
        &[0x12, 0x34, 0, 1, b'v', b'x'],
    )
}

fn tcp(source: u16, destination: u16) -> Vec<u8> {
    let mut segment = Vec::with_capacity(20);
    segment.extend_from_slice(&source.to_be_bytes());
    segment.extend_from_slice(&destination.to_be_bytes());
    segment.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
    segment
}

fn udp(source: u16, destination: u16, payload: &[u8]) -> Vec<u8> {
    let length = u16::try_from(8 + payload.len()).expect("a datagram size");
    let mut datagram = Vec::with_capacity(8 + payload.len());
    datagram.extend_from_slice(&source.to_be_bytes());
    datagram.extend_from_slice(&destination.to_be_bytes());
    datagram.extend_from_slice(&length.to_be_bytes());
    datagram.extend_from_slice(&[0, 0]);
    datagram.extend_from_slice(payload);
    datagram
}

/// The address of `machine` under the cluster's prefix.
fn global(machine: Address) -> Address6 {
    v6::global(&PREFIX, machine)
}

fn address(text: &str) -> Address6 {
    text.parse::<std::net::Ipv6Addr>()
        .expect("an address")
        .octets()
}

/// The group a neighbour solicitation for `target` is sent to, and the
/// hardware address its frame is sent to.
fn solicited_node(target: &Address6) -> (Address6, Hardware) {
    let mut group = address("ff02::1:ff00:0");
    group[13..].copy_from_slice(&target[13..]);
    (
        group,
        [0x33, 0x33, group[12], group[13], group[14], group[15]],
    )
}

/// What the sender's machine sends to the gateway's hardware address, as
/// everything a machine sends off its link is.
fn from_the_sender(source: Address6, destination: Address6, next: u8, payload: &[u8]) -> Vec<u8> {
    frame(
        hardware(GATEWAY),
        hardware(SENDER),
        ETHERNET_IPV6,
        &ipv6(source, destination, next, v6::HOP_LIMIT, payload),
    )
}

/// What the host sends out of the worker's device, whose hardware address
/// is the gateway's: the kernel asks no neighbour there, and sends each frame
/// to the device's own address.
fn from_the_host(source: Address6, destination: Address6, next: u8, payload: &[u8]) -> Vec<u8> {
    frame(
        hardware(GATEWAY),
        hardware(GATEWAY),
        ETHERNET_IPV6,
        &ipv6(source, destination, next, v6::HOP_LIMIT - 1, payload),
    )
}

/// What a worker elsewhere wraps of a machine's: the frame as the machine
/// `by` sent it to the gateway, its hop limit lowered at the tap there.
fn wrapped_from(by: Address, source: Address6, destination: Address6, payload: &[u8]) -> Vec<u8> {
    frame(
        hardware(GATEWAY),
        hardware(by),
        ETHERNET_IPV6,
        &ipv6(source, destination, v6::TCP, v6::HOP_LIMIT - 1, payload),
    )
}

/// A TCP segment the machine at `by` elsewhere sends the machine at `to`.
fn from_elsewhere(by: Address, to: Address) -> Vec<u8> {
    wrapped_from(by, global(by), global(to), &tcp(40000, 443))
}

fn echo_from_the_sender(destination: Address6) -> Vec<u8> {
    let source = global(SENDER);
    let request = echo(&source, &destination, kind::ECHO_REQUEST);
    from_the_sender(source, destination, v6::ICMP6, &request)
}

fn tcp_from_the_sender(destination: Address6, port: u16) -> Vec<u8> {
    from_the_sender(global(SENDER), destination, v6::TCP, &tcp(40000, port))
}

/// A neighbour solicitation as a machine sends it: to the target's group
/// with its own hardware address as an option, or without one when it is
/// from the unspecified address, as a machine trying an address sends it.
#[derive(Clone, Copy)]
struct Solicitation {
    by: Hardware,
    source: Address6,
    target: Address6,
    /// To the target itself, as a machine sure of a neighbour asks whether
    /// it is still there, and not to the target's group.
    unicast: bool,
    hop_limit: u8,
    code: u8,
}

impl Solicitation {
    fn of(source: Address6, target: Address6) -> Self {
        Self {
            by: hardware(SENDER),
            source,
            target,
            unicast: false,
            hop_limit: v6::NEIGHBOURS_HOP_LIMIT,
            code: 0,
        }
    }

    fn message(&self, destination: &Address6) -> Vec<u8> {
        let mut rest = vec![0; 4];
        rest.extend_from_slice(&self.target);
        if self.source != v6::UNSPECIFIED {
            rest.extend_from_slice(&[1, 1]);
            rest.extend_from_slice(&self.by);
        }
        icmp6(
            &self.source,
            destination,
            kind::NEIGHBOUR_SOLICITATION,
            self.code,
            &rest,
        )
    }

    fn frame(&self) -> Vec<u8> {
        let (destination, to) = match self.unicast {
            true => (self.target, hardware(GATEWAY)),
            false => solicited_node(&self.target),
        };
        frame(
            to,
            self.by,
            ETHERNET_IPV6,
            &ipv6(
                self.source,
                destination,
                v6::ICMP6,
                self.hop_limit,
                &self.message(&destination),
            ),
        )
    }
}

/// A router solicitation as a machine sends it, to every router of the link.
#[derive(Clone, Copy)]
struct Asking {
    source: Address6,
    hop_limit: u8,
    code: u8,
    /// Whether it names the machine's hardware address in an option.
    option: bool,
}

impl Asking {
    fn from(source: Address6) -> Self {
        Self {
            source,
            hop_limit: v6::NEIGHBOURS_HOP_LIMIT,
            code: 0,
            option: true,
        }
    }

    fn frame(&self) -> Vec<u8> {
        let routers = address("ff02::2");
        let mut rest = vec![0; 4];
        if self.option {
            rest.extend_from_slice(&[1, 1]);
            rest.extend_from_slice(&hardware(SENDER));
        }
        let message = icmp6(
            &self.source,
            &routers,
            kind::ROUTER_SOLICITATION,
            self.code,
            &rest,
        );
        frame(
            [0x33, 0x33, 0, 0, 0, 2],
            hardware(SENDER),
            ETHERNET_IPV6,
            &ipv6(self.source, routers, v6::ICMP6, self.hop_limit, &message),
        )
    }
}

/// A neighbour advertisement as a machine sends it when the worker asks it,
/// from the gateway's link-local address, whose an address is.
#[derive(Clone, Copy)]
struct Advertisement {
    by: Hardware,
    source: Address6,
    destination: Address6,
    target: Address6,
    /// Whether it is a router's, was asked for and overrides what was known.
    flags: u8,
    hop_limit: u8,
    code: u8,
    /// Whether it names the hardware address the target is at in an option,
    /// which an answer to what was asked of the machine alone may leave out.
    option: bool,
}

impl Advertisement {
    fn of(source: Address6, target: Address6) -> Self {
        Self {
            by: hardware(SENDER),
            source,
            destination: v6::link_local(GATEWAY),
            target,
            flags: 0x60,
            hop_limit: v6::NEIGHBOURS_HOP_LIMIT,
            code: 0,
            option: true,
        }
    }

    fn frame(&self) -> Vec<u8> {
        let mut rest = vec![self.flags, 0, 0, 0];
        rest.extend_from_slice(&self.target);
        if self.option {
            rest.extend_from_slice(&[2, 1]);
            rest.extend_from_slice(&self.by);
        }
        let message = icmp6(
            &self.source,
            &self.destination,
            kind::NEIGHBOUR_ADVERTISEMENT,
            self.code,
            &rest,
        );
        let to = match v6::is_multicast(&self.destination) {
            true => [0x33, 0x33, 0, 0, 0, 1],
            false => hardware(GATEWAY),
        };
        frame(
            to,
            self.by,
            ETHERNET_IPV6,
            &ipv6(
                self.source,
                self.destination,
                v6::ICMP6,
                self.hop_limit,
                &message,
            ),
        )
    }
}

fn dropped(run: &Run, why: u32) {
    assert_eq!(run.action, DROPPED);
    assert_eq!(run.trace.action, DROPPED as u32);
    assert_eq!(
        run.trace.reason,
        why,
        "dropped as {}, not as {}",
        reason::name(run.trace.reason),
        reason::name(why)
    );
}

/// The program decided nothing about the frame: it left it to the next
/// program of the hook, untouched, and said nothing of it.
fn passed_on(run: &Run, sent: &[u8]) {
    assert_eq!(run.action, NEXT);
    assert_eq!(run.trace, UNTOUCHED);
    assert_eq!(run.packet, sent);
}

fn redirected(run: &Run, ifindex: u32) {
    assert_eq!(run.action, REDIRECTED);
    assert_eq!(
        run.trace,
        Trace {
            action: REDIRECTED as u32,
            ifindex,
            ..Trace::default()
        }
    );
}

fn wrapped_to(run: &Run, remote: Address, wrapping: u32) {
    assert_eq!(run.action, REDIRECTED);
    assert_eq!(
        run.trace,
        Trace {
            action: REDIRECTED as u32,
            ifindex: TUNNEL,
            remote,
            wrapped: wrapping,
            ..Trace::default()
        }
    );
}

/// The frame goes into the host as the machine sent it: nothing but the host
/// routes it on, so its hop limit is the host's to lower.
fn into_the_host(run: &Run, sent: &[u8]) {
    redirected(run, DEVICE);
    assert_eq!(run.packet[..6], hardware(GATEWAY));
    assert_eq!(run.packet[6..], sent[6..]);
}

/// The frame left is the gateway's `answer` to the sender's machine, sent
/// back out of its tap.
fn answered(run: &Run, answer: &[u8]) {
    redirected(run, LOOPBACK);
    assert_eq!(
        run.packet,
        frame(hardware(SENDER), hardware(GATEWAY), ETHERNET_IPV6, answer)
    );
    assert!(checksum_holds(&run.packet), "the answer's checksum");
}

/// The frame left is `sent` as the gateway hands it to `receiver`: between
/// the gateway's and the receiver's hardware addresses, and one hop on when
/// the gateway routed it between two machines.
fn delivered(run: &Run, sent: &[u8], receiver: Address, hops: u8) {
    assert_eq!(run.packet.len(), sent.len());
    assert_eq!(run.packet[..6], hardware(receiver));
    assert_eq!(run.packet[6..12], hardware(GATEWAY));
    assert_eq!(run.packet[12..HOP_LIMIT], sent[12..HOP_LIMIT]);
    assert_eq!(run.packet[HOP_LIMIT], sent[HOP_LIMIT] - hops);
    assert_eq!(run.packet[HOP_LIMIT + 1..], sent[HOP_LIMIT + 1..]);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_is_not_ipv6_is_passed_on_by_each_program() {
    let mut kernel = Kernel::new();
    let mut ipv4 = vec![0x45, 0, 0, 40, 0, 1, 0x40, 0, 64, protocol::TCP, 0, 0];
    ipv4.extend_from_slice(&SENDER);
    ipv4.extend_from_slice(&NEIGHBOUR);
    ipv4.extend_from_slice(&tcp(40000, 443));
    let mut arp = vec![0, 1, 0x08, 0, 6, 4, 0, 1];
    arp.extend_from_slice(&hardware(SENDER));
    arp.extend_from_slice(&SENDER);
    arp.extend_from_slice(&[0; 6]);
    arp.extend_from_slice(&GATEWAY);
    for sent in [
        frame(hardware(GATEWAY), hardware(SENDER), ETHERNET_IPV4, &ipv4),
        frame([0xff; 6], hardware(SENDER), ETHERNET_ARP, &arp),
        // An EtherType no program knows, and a frame that ends with it.
        frame(hardware(GATEWAY), hardware(SENDER), 0x88cc, &[0; 46]),
        frame(hardware(GATEWAY), hardware(SENDER), 0x88cc, &[]),
    ] {
        let before = kernel.counts();
        passed_on(&kernel.sent_by_the_machine(&sent), &sent);
        passed_on(&kernel.sent_by_this_host(&sent), &sent);
        passed_on(
            &kernel.sent_by_another_host(&sent, OTHER_WORKER, wrapped::NORMAL),
            &sent,
        );
        assert_eq!(kernel.counts(), before, "nothing is counted as dropped");
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn with_ipv6_off_every_frame_is_passed_on() {
    let mut kernel = Kernel::new();
    let never_written = Config6 {
        prefix: [0; 8],
        outside: 0,
        flags: 0,
        advertisement: [0; v6::ROUTER_ADVERTISEMENT],
    };
    // A worker whose prefix was taken away again writes the flag clear,
    // whatever else is left in the map.
    let switched_off = Config6 { flags: 0, ..ON };
    let asks = Asking::from(v6::link_local(SENDER)).frame();
    let echo = echo_from_the_sender(global(NEIGHBOUR));
    for off in [never_written, switched_off] {
        kernel.ipv6(&off);
        for sent in [&asks, &echo] {
            let before = kernel.counts();
            passed_on(&kernel.sent_by_the_machine(sent), sent);
            passed_on(&kernel.sent_by_this_host(sent), sent);
            passed_on(
                &kernel.sent_by_another_host(sent, OTHER_WORKER, wrapped::NORMAL),
                sent,
            );
            assert_eq!(kernel.counts(), before, "nothing is counted as dropped");
        }
        assert_eq!(kernel.asked(SENDER), None);
        assert_eq!(kernel.seen(SENDER), None);
    }
    kernel.ipv6(&ON);
    redirected(&kernel.sent_by_the_machine(&asks), LOOPBACK);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_machine_that_asks_for_a_router_is_told_the_clusters_prefix() {
    let mut kernel = Kernel::new();
    let advertisement = v6::router_advertisement(&PREFIX, GATEWAY, MTU);
    for asking in [
        Asking::from(v6::link_local(SENDER)),
        Asking {
            option: false,
            ..Asking::from(v6::link_local(SENDER))
        },
    ] {
        let run = kernel.sent_by_the_machine(&asking.frame());
        answered(&run, &advertisement);
        assert_eq!(run.packet.len(), ETHERNET + v6::ROUTER_ADVERTISEMENT);
    }
    // What a guest reads in it, said here apart from the builder: from the
    // gateway's link-local address to every node, hop limit 255; the gateway
    // for 65535 seconds; its hardware address; the MTU; the prefix, to make
    // an address of and not on the link.
    let run = kernel.sent_by_the_machine(&Asking::from(v6::link_local(SENDER)).frame());
    let packet = &run.packet[ETHERNET..];
    assert_eq!(packet[..8], [0x60, 0, 0, 0, 0, 64, 58, 255]);
    assert_eq!(packet[8..24], address("fe80::aff:fe40:1"));
    assert_eq!(packet[24..40], address("ff02::1"));
    assert_eq!(packet[40..42], [134, 0]);
    assert_eq!(packet[44..56], [64, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(packet[56..64], [1, 1, 0x02, 0x00, 10, 64, 0, 1]);
    assert_eq!(packet[64..72], [5, 1, 0, 0, 0, 0, 0x05, 0xaa]);
    assert_eq!(packet[72..76], [3, 4, 64, 0x40]);
    assert_eq!(
        packet[76..88],
        [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]
    );
    assert_eq!(packet[88..104], address("fd5a:172b:1::"));
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn the_worker_knows_which_machines_asked_for_a_router() {
    let mut kernel = Kernel::new();
    assert_eq!(kernel.asked(SENDER), None);
    redirected(
        &kernel.sent_by_the_machine(&Asking::from(v6::link_local(SENDER)).frame()),
        LOOPBACK,
    );
    let first = kernel.asked(SENDER).expect("the sender asked");
    assert!(first > 0);
    redirected(
        &kernel.sent_by_the_machine(&Asking::from(v6::link_local(SENDER)).frame()),
        LOOPBACK,
    );
    assert!(kernel.asked(SENDER).expect("the sender asked") > first);
    assert_eq!(kernel.asked(NEIGHBOUR), None);
    // Asking for a router is no traffic of the machine's, as asking for its
    // settings over IPv4 is none.
    assert_eq!(kernel.seen(SENDER), None);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_router_is_asked_for_only_from_the_machines_own_link_local_address() {
    let mut kernel = Kernel::new();
    let own = v6::link_local(SENDER);
    for (asking, why) in [
        (Asking::from(v6::link_local(NEIGHBOUR)), reason::SPOOFED),
        (Asking::from(global(SENDER)), reason::SPOOFED),
        // The link-local address a guest makes of a random identifier.
        (
            Asking::from(address("fe80::1c2f:8a11:9d0e:77aa")),
            reason::SPOOFED,
        ),
        (Asking::from(v6::UNSPECIFIED), reason::NEIGHBOURS),
        (
            Asking {
                hop_limit: 254,
                ..Asking::from(own)
            },
            reason::NEIGHBOURS,
        ),
        (
            Asking {
                code: 1,
                ..Asking::from(own)
            },
            reason::NEIGHBOURS,
        ),
    ] {
        let sent = asking.frame();
        let run = kernel.sent_by_the_machine(&sent);
        dropped(&run, why);
        assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
    }
    let mut another = Asking::from(own).frame();
    another[6..12].copy_from_slice(&hardware(NEIGHBOUR));
    dropped(&kernel.sent_by_the_machine(&another), reason::SPOOFED);
    assert_eq!(kernel.asked(SENDER), None);
    assert_eq!(kernel.asked(NEIGHBOUR), None);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_machine_that_answers_the_workers_question_is_noted_as_one_that_asked() {
    let mut kernel = Kernel::new();
    let own = v6::link_local(SENDER);
    let answer = Advertisement::of(own, own);
    let mut last = 0;
    for answer in [
        answer,
        // Without the option, as the answer to what was asked of it alone.
        Advertisement {
            option: false,
            ..answer
        },
        // One that does not say it overrides what was known, and one from a
        // machine that routes for others within itself.
        Advertisement {
            flags: 0x40,
            ..answer
        },
        Advertisement {
            flags: 0xe0,
            ..answer
        },
    ] {
        let sent = answer.frame();
        let run = kernel.sent_by_the_machine(&sent);
        // Noted, and carried on to nobody.
        dropped(&run, reason::NEIGHBOURS);
        assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
        let noted = kernel.asked(SENDER).expect("the sender answered");
        assert!(noted > last);
        last = noted;
    }
    assert_eq!(kernel.asked(NEIGHBOUR), None);
    // Answering the worker is no traffic of the machine's.
    assert_eq!(kernel.seen(SENDER), None);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn the_answer_a_linux_guest_gives_notes_the_machine() {
    let mut kernel = Kernel::new();
    // What a guest on Linux 7.0 at 10.64.0.2 answered the gateway asking it
    // alone, byte for byte after the IPv6 header: asked for, overriding
    // nothing, and without the option that names its hardware address.
    let message = [
        0x88, 0x00, 0x20, 0x65, 0x40, 0x00, 0x00, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x02,
    ];
    let own = address("fe80::aff:fe40:2");
    assert_eq!(own, v6::link_local(SENDER));
    let sent = frame(
        hardware(GATEWAY),
        hardware(SENDER),
        ETHERNET_IPV6,
        &ipv6(
            own,
            address("fe80::aff:fe40:1"),
            v6::ICMP6,
            v6::NEIGHBOURS_HOP_LIMIT,
            &message,
        ),
    );
    assert_eq!(sent.len(), ETHERNET + 40 + 24);
    assert!(checksum_holds(&sent));
    assert_eq!(
        sent,
        Advertisement {
            flags: 0x40,
            option: false,
            ..Advertisement::of(own, own)
        }
        .frame()
    );
    let run = kernel.sent_by_the_machine(&sent);
    dropped(&run, reason::NEIGHBOURS);
    assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
    assert!(kernel.asked(SENDER).is_some(), "the sender answered");
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn only_an_answer_for_the_machines_own_link_local_address_from_it_notes_the_machine() {
    let mut kernel = Kernel::new();
    let own = v6::link_local(SENDER);
    let answer = Advertisement::of(own, own);
    for (advertisement, why) in [
        // For another address: a neighbour's, the gateway's, its own global
        // one, and the link-local address a guest makes of a random
        // identifier.
        (
            Advertisement::of(own, v6::link_local(NEIGHBOUR)),
            reason::NEIGHBOURS,
        ),
        (
            Advertisement::of(own, v6::link_local(GATEWAY)),
            reason::NEIGHBOURS,
        ),
        (Advertisement::of(own, global(SENDER)), reason::NEIGHBOURS),
        (
            Advertisement::of(own, address("fe80::1c2f:8a11:9d0e:77aa")),
            reason::NEIGHBOURS,
        ),
        // To another than the gateway that asked: unasked to every node of
        // the link, as a machine says its address is now at another hardware
        // address, to a neighbour, and to the gateway's other address.
        (
            Advertisement {
                destination: v6::ALL_NODES,
                flags: 0x20,
                ..answer
            },
            reason::NEIGHBOURS,
        ),
        (
            Advertisement {
                destination: v6::link_local(NEIGHBOUR),
                ..answer
            },
            reason::NEIGHBOURS,
        ),
        (
            Advertisement {
                destination: global(GATEWAY),
                ..answer
            },
            reason::NEIGHBOURS,
        ),
        // From another address, whatever it is for.
        (Advertisement::of(global(SENDER), own), reason::NEIGHBOURS),
        (
            Advertisement::of(v6::link_local(NEIGHBOUR), own),
            reason::NEIGHBOURS,
        ),
        (
            Advertisement::of(v6::link_local(NEIGHBOUR), v6::link_local(NEIGHBOUR)),
            reason::NEIGHBOURS,
        ),
        (
            Advertisement::of(v6::link_local(GATEWAY), own),
            reason::NEIGHBOURS,
        ),
        (Advertisement::of(v6::UNSPECIFIED, own), reason::NEIGHBOURS),
        // One that crossed a router, and one that is no advertisement any
        // neighbour takes.
        (
            Advertisement {
                hop_limit: 254,
                ..answer
            },
            reason::NEIGHBOURS,
        ),
        (Advertisement { code: 1, ..answer }, reason::NEIGHBOURS),
        // From another device's hardware address.
        (
            Advertisement {
                by: hardware(NEIGHBOUR),
                ..answer
            },
            reason::SPOOFED,
        ),
    ] {
        let sent = advertisement.frame();
        let run = kernel.sent_by_the_machine(&sent);
        dropped(&run, why);
        assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
        assert_eq!(kernel.asked(SENDER), None);
    }
    // One cut before the end of the address it is for, and one whose header
    // says it carries less than that.
    let whole = Advertisement {
        option: false,
        ..answer
    }
    .frame();
    dropped(
        &kernel.sent_by_the_machine(&whole[..whole.len() - 1]),
        reason::NEIGHBOURS,
    );
    let mut less = whole.clone();
    less[ETHERNET + 4..ETHERNET + 6].copy_from_slice(&23u16.to_be_bytes());
    dropped(&kernel.sent_by_the_machine(&less), reason::NEIGHBOURS);
    assert_eq!(kernel.asked(SENDER), None);
    assert_eq!(kernel.asked(NEIGHBOUR), None);
    // The whole of it is what notes.
    dropped(&kernel.sent_by_the_machine(&whole), reason::NEIGHBOURS);
    assert!(kernel.asked(SENDER).is_some());
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_net_of_a_connected_network_that_answers_is_not_noted() {
    let mut kernel = Kernel::new();
    // The sender's tap is a net's of a connected network: the cluster's own
    // nets know nothing of it, and it has no address under the prefix.
    kernel
        .hash::<u32, Tap>(names::TAPS)
        .remove(&LOOPBACK)
        .expect("the tap was the cluster's");
    kernel
        .hash::<u32, Scoped>(names::SCOPED_TAPS)
        .insert(
            &LOOPBACK,
            &Scoped {
                vni: 7,
                address: SENDER,
            },
            0,
        )
        .expect("tap");
    let own = v6::link_local(SENDER);
    let sent = Advertisement::of(own, own).frame();
    dropped(&kernel.sent_by_the_machine(&sent), reason::NO_TAP);
    dropped(
        &kernel.sent_by_the_machine(&Asking::from(own).frame()),
        reason::NO_TAP,
    );
    assert_eq!(kernel.asked(SENDER), None);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn the_gateway_answers_for_its_own_link_local_address() {
    let mut kernel = Kernel::new();
    let gateway = v6::link_local(GATEWAY);
    for source in [v6::link_local(SENDER), global(SENDER)] {
        for unicast in [false, true] {
            let asks = Solicitation {
                unicast,
                ..Solicitation::of(source, gateway)
            };
            let run = kernel.sent_by_the_machine(&asks.frame());
            answered(
                &run,
                &v6::neighbour_advertisement(&gateway, hardware(GATEWAY), &source),
            );
        }
    }
    // What a guest reads in it, said here apart from the builder: from the
    // address asked about to the asker, hop limit 255; router, solicited,
    // override; the address again; the gateway's hardware address.
    let asks = Solicitation::of(v6::link_local(SENDER), gateway);
    let run = kernel.sent_by_the_machine(&asks.frame());
    let packet = &run.packet[ETHERNET..];
    assert_eq!(packet.len(), v6::NEIGHBOUR_ADVERTISEMENT);
    assert_eq!(packet[..8], [0x60, 0, 0, 0, 0, 32, 58, 255]);
    assert_eq!(packet[8..24], address("fe80::aff:fe40:1"));
    assert_eq!(packet[24..40], address("fe80::aff:fe40:2"));
    assert_eq!(packet[40..42], [136, 0]);
    assert_eq!(packet[44..48], [0xe0, 0, 0, 0]);
    assert_eq!(packet[48..64], address("fe80::aff:fe40:1"));
    assert_eq!(packet[64..72], [2, 1, 0x02, 0x00, 10, 64, 0, 1]);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn the_gateway_answers_for_every_other_address_under_the_prefix() {
    let mut kernel = Kernel::new();
    let source = global(SENDER);
    for target in [
        global(NEIGHBOUR),
        global(REMOTE),
        global(FOREIGN),
        global(GATEWAY),
        // No machine's, as the gateway answers ARP for any address: what is
        // then sent there is dropped for want of a route.
        global(NOBODY),
        address("fd5a:172b:1::1"),
    ] {
        let run = kernel.sent_by_the_machine(&Solicitation::of(source, target).frame());
        answered(
            &run,
            &v6::neighbour_advertisement(&target, hardware(GATEWAY), &source),
        );
    }
    // A longer frame than the answer is cut to it.
    let mut padded = Solicitation::of(source, global(NEIGHBOUR)).frame();
    padded.extend_from_slice(&[0; 40]);
    let run = kernel.sent_by_the_machine(&padded);
    assert_eq!(run.packet.len(), ETHERNET + v6::NEIGHBOUR_ADVERTISEMENT);
    redirected(&run, LOOPBACK);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_machine_trying_an_address_is_never_answered() {
    let mut kernel = Kernel::new();
    for target in [
        v6::link_local(SENDER),
        global(SENDER),
        // The addresses a guest makes of a random identifier: an answer
        // would tell it they are taken, and it would try others for ever.
        address("fe80::1c2f:8a11:9d0e:77aa"),
        address("fd5a:172b:1:0:1c2f:8a11:9d0e:77aa"),
        global(NEIGHBOUR),
        v6::link_local(GATEWAY),
    ] {
        let sent = Solicitation::of(v6::UNSPECIFIED, target).frame();
        let run = kernel.sent_by_the_machine(&sent);
        dropped(&run, reason::NEIGHBOURS);
        assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn the_gateway_answers_for_no_address_it_does_not_stand_for() {
    let mut kernel = Kernel::new();
    for source in [v6::link_local(SENDER), global(SENDER)] {
        for target in [
            global(SENDER),
            v6::link_local(SENDER),
            v6::link_local(NEIGHBOUR),
            address("2001:db8::1"),
            address("ff02::1"),
            v6::UNSPECIFIED,
        ] {
            for unicast in [false, true] {
                let asks = Solicitation {
                    unicast,
                    ..Solicitation::of(source, target)
                };
                dropped(
                    &kernel.sent_by_the_machine(&asks.frame()),
                    reason::NEIGHBOURS,
                );
            }
        }
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_solicitation_in_another_machines_name_is_dropped() {
    let mut kernel = Kernel::new();
    let gateway = v6::link_local(GATEWAY);
    for source in [
        v6::link_local(NEIGHBOUR),
        global(NEIGHBOUR),
        address("fe80::1c2f:8a11:9d0e:77aa"),
        address("2001:db8::1"),
    ] {
        dropped(
            &kernel.sent_by_the_machine(&Solicitation::of(source, gateway).frame()),
            reason::SPOOFED,
        );
    }
    let another = Solicitation {
        by: hardware(NEIGHBOUR),
        ..Solicitation::of(v6::link_local(SENDER), gateway)
    };
    dropped(
        &kernel.sent_by_the_machine(&another.frame()),
        reason::SPOOFED,
    );
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_solicitation_no_neighbour_sent_is_dropped() {
    let mut kernel = Kernel::new();
    let asks = Solicitation::of(v6::link_local(SENDER), v6::link_local(GATEWAY));
    for not_a_neighbours in [
        Solicitation {
            hop_limit: 254,
            ..asks
        },
        Solicitation {
            hop_limit: 64,
            ..asks
        },
        Solicitation { code: 1, ..asks },
    ] {
        dropped(
            &kernel.sent_by_the_machine(&not_a_neighbours.frame()),
            reason::NEIGHBOURS,
        );
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_machine_is_no_router_and_speaks_for_no_neighbour() {
    let mut kernel = Kernel::new();
    let own = v6::link_local(SENDER);
    let everyone = address("ff02::1");
    let mut advertised = vec![0xa0, 0, 0, 0];
    advertised.extend_from_slice(&global(NEIGHBOUR));
    advertised.extend_from_slice(&[2, 1]);
    advertised.extend_from_slice(&hardware(SENDER));
    let mut redirect = vec![0; 4];
    redirect.extend_from_slice(&own);
    redirect.extend_from_slice(&address("2001:db8::1"));
    for (source, destination) in [
        (own, everyone),
        (own, v6::link_local(NEIGHBOUR)),
        (global(SENDER), global(NEIGHBOUR)),
        (v6::link_local(GATEWAY), everyone),
    ] {
        for (kind, rest) in [
            (
                kind::ROUTER_ADVERTISEMENT,
                &[64, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0][..],
            ),
            (kind::NEIGHBOUR_ADVERTISEMENT, &advertised[..]),
            (kind::REDIRECT, &redirect[..]),
        ] {
            let message = icmp6(&source, &destination, kind, 0, rest);
            let sent = frame(
                hardware(NEIGHBOUR),
                hardware(SENDER),
                ETHERNET_IPV6,
                &ipv6(
                    source,
                    destination,
                    v6::ICMP6,
                    v6::NEIGHBOURS_HOP_LIMIT,
                    &message,
                ),
            );
            dropped(&kernel.sent_by_the_machine(&sent), reason::NEIGHBOURS);
        }
    }
    // None of it is the machine's answer for its own link-local address.
    assert_eq!(kernel.asked(SENDER), None);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_solicitation_hidden_behind_an_extension_header_is_not_answered() {
    let mut kernel = Kernel::new();
    // Eight bytes of hop-by-hop options that say ICMPv6 follows, then the
    // solicitation: a receiver that walks the header finds it.
    let hidden = |source: Address6, destination: Address6, target: Address6| {
        let mut payload = vec![v6::ICMP6, 0, 1, 4, 0, 0, 0, 0];
        payload.extend_from_slice(&Solicitation::of(source, target).message(&destination));
        frame(
            hardware(GATEWAY),
            hardware(SENDER),
            ETHERNET_IPV6,
            &ipv6(
                source,
                destination,
                HOP_BY_HOP,
                v6::NEIGHBOURS_HOP_LIMIT,
                &payload,
            ),
        )
    };
    let gateway = v6::link_local(GATEWAY);
    let (group, _) = solicited_node(&gateway);
    dropped(
        &kernel.sent_by_the_machine(&hidden(v6::link_local(SENDER), group, gateway)),
        reason::NEIGHBOURS,
    );
    dropped(
        &kernel.sent_by_the_machine(&hidden(v6::link_local(SENDER), gateway, gateway)),
        reason::SPOOFED,
    );
    // To a neighbour it goes on as any packet of the machine's does, and
    // arrives with a hop limit no receiver takes neighbour discovery with.
    let sent = hidden(global(SENDER), global(NEIGHBOUR), global(NEIGHBOUR));
    let run = kernel.sent_by_the_machine(&sent);
    redirected(&run, NEIGHBOURS_TAP);
    delivered(&run, &sent, NEIGHBOUR, 1);
    assert_eq!(run.packet[HOP_LIMIT], 254);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_packet_for_a_neighbour_here_arrives_from_the_gateway_one_hop_on() {
    let mut kernel = Kernel::new();
    let neighbour = global(NEIGHBOUR);
    for sent in [
        echo_from_the_sender(neighbour),
        tcp_from_the_sender(neighbour, 443),
        from_the_sender(
            global(SENDER),
            neighbour,
            v6::UDP,
            &udp(40000, 53, b"names"),
        ),
        // Whatever it carries, an extension header or nothing at all.
        from_the_sender(global(SENDER), neighbour, NO_NEXT_HEADER, &[]),
    ] {
        let run = kernel.sent_by_the_machine(&sent);
        redirected(&run, NEIGHBOURS_TAP);
        delivered(&run, &sent, NEIGHBOUR, 1);
        assert_eq!(run.packet[HOP_LIMIT], v6::HOP_LIMIT - 1);
    }
    assert!(kernel.seen(SENDER).is_some(), "the sender is seen to send");
    assert!(
        kernel.seen(NEIGHBOUR).is_some(),
        "the neighbour is seen to be sent to"
    );
    // To itself, by way of the gateway, as over IPv4.
    let sent = echo_from_the_sender(global(SENDER));
    let run = kernel.sent_by_the_machine(&sent);
    redirected(&run, LOOPBACK);
    delivered(&run, &sent, SENDER, 1);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_packet_for_a_machine_on_another_worker_is_wrapped_to_it() {
    let mut kernel = Kernel::new();
    for (machine, worker) in [(REMOTE, OTHER_WORKER), (MOVED, NEW_WORKER)] {
        let sent = echo_from_the_sender(global(machine));
        let run = kernel.sent_by_the_machine(&sent);
        wrapped_to(&run, worker, wrapped::NORMAL);
        // The frame goes into the tunnel as the machine sent it, one hop on.
        assert_eq!(run.packet[..HOP_LIMIT], sent[..HOP_LIMIT]);
        assert_eq!(run.packet[HOP_LIMIT], v6::HOP_LIMIT - 1);
        assert_eq!(run.packet[HOP_LIMIT + 1..], sent[HOP_LIMIT + 1..]);
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_source_that_is_not_the_machines_own_address_is_dropped() {
    let mut kernel = Kernel::new();
    let neighbour = global(NEIGHBOUR);
    for source in [
        global(NEIGHBOUR),
        global(GATEWAY),
        // Its own link-local address reaches the gateway's ears only.
        v6::link_local(SENDER),
        v6::UNSPECIFIED,
        address("2001:db8::2"),
        // Its own identifier under another prefix, and another under its own.
        address("fd5a:172b:2::aff:fe40:2"),
        address("fd5a:172b:1:0:1c2f:8a11:9d0e:77aa"),
    ] {
        let request = echo(&source, &neighbour, kind::ECHO_REQUEST);
        let sent = from_the_sender(source, neighbour, v6::ICMP6, &request);
        dropped(&kernel.sent_by_the_machine(&sent), reason::SPOOFED);
    }
    let mut another = echo_from_the_sender(neighbour);
    another[6..12].copy_from_slice(&hardware(NEIGHBOUR));
    dropped(&kernel.sent_by_the_machine(&another), reason::SPOOFED);
    assert_eq!(kernel.seen(SENDER), None, "none of it is the machine's");
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_machine_of_another_network_is_not_reached() {
    let mut kernel = Kernel::new();
    for machine in [FOREIGN, FOREIGN_REMOTE] {
        for sent in [
            echo_from_the_sender(global(machine)),
            tcp_from_the_sender(global(machine), 22),
        ] {
            dropped(&kernel.sent_by_the_machine(&sent), reason::OTHER_NETWORK);
        }
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn an_address_under_the_prefix_that_is_no_machines_has_no_route() {
    let mut kernel = Kernel::new();
    for destination in [
        global(NOBODY),
        // Identifiers no device of a machine has: nothing is looked up.
        address("fd5a:172b:1::1"),
        address("fd5a:172b:1::"),
        address("fd5a:172b:1:0:1c2f:8a11:9d0e:77aa"),
        address("fd5a:172b:1:0:200:aff:fe40:3"),
    ] {
        dropped(
            &kernel.sent_by_the_machine(&echo_from_the_sender(destination)),
            reason::NO_ROUTE,
        );
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_packet_whose_hop_limit_ran_out_goes_no_further() {
    let mut kernel = Kernel::new();
    let neighbour = global(NEIGHBOUR);
    for (hop_limit, machine) in [(0, NEIGHBOUR), (1, NEIGHBOUR), (1, REMOTE)] {
        let mut sent = echo_from_the_sender(global(machine));
        sent[HOP_LIMIT] = hop_limit;
        let run = kernel.sent_by_the_machine(&sent);
        dropped(&run, reason::HOP_LIMIT);
        assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
    }
    let mut sent = echo_from_the_sender(neighbour);
    sent[HOP_LIMIT] = 2;
    let run = kernel.sent_by_the_machine(&sent);
    redirected(&run, NEIGHBOURS_TAP);
    assert_eq!(run.packet[HOP_LIMIT], 1);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_a_machine_sends_to_a_group_reaches_nobody() {
    let mut kernel = Kernel::new();
    let own = v6::link_local(SENDER);
    let everyone = address("ff02::1");
    // A report of the groups the machine listens to, as every guest sends
    // when its link comes up: behind a hop-by-hop header, to ff02::16.
    let listeners = address("ff02::16");
    let mut report = vec![v6::ICMP6, 0, 5, 2, 0, 0, 1, 0];
    report.extend_from_slice(&icmp6(&own, &listeners, 143, 0, &[0, 0, 0, 0]));
    for sent in [
        from_the_sender(own, listeners, HOP_BY_HOP, &report),
        from_the_sender(
            own,
            everyone,
            v6::ICMP6,
            &echo(&own, &everyone, kind::ECHO_REQUEST),
        ),
        echo_from_the_sender(everyone),
        from_the_sender(
            global(SENDER),
            address("ff02::fb"),
            v6::UDP,
            &udp(5353, 5353, b"names"),
        ),
        tcp_from_the_sender(address("ff0e::1"), 443),
    ] {
        dropped(&kernel.sent_by_the_machine(&sent), reason::NEIGHBOURS);
    }
    assert_eq!(kernel.seen(SENDER), None);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_machine_sends_the_gateway_nothing_but_the_answer_to_an_echo() {
    let mut kernel = Kernel::new();
    let gateway = global(GATEWAY);
    let source = global(SENDER);
    let answer = from_the_sender(
        source,
        gateway,
        v6::ICMP6,
        &echo(&source, &gateway, kind::ECHO_REPLY),
    );
    into_the_host(&kernel.sent_by_the_machine(&answer), &answer);
    // An answer with nothing after its header is one still; a frame that
    // ends before the header is none.
    into_the_host(
        &kernel.sent_by_the_machine(&answer[..CARRIED + 4]),
        &answer[..CARRIED + 4],
    );
    let mut hidden = vec![v6::ICMP6, 0, 1, 4, 0, 0, 0, 0];
    hidden.extend_from_slice(&echo(&source, &gateway, kind::ECHO_REPLY));
    for sent in [
        echo_from_the_sender(gateway),
        tcp_from_the_sender(gateway, 22),
        from_the_sender(source, gateway, v6::UDP, &udp(40000, 53, b"names")),
        from_the_sender(source, gateway, HOP_BY_HOP, &hidden),
        from_the_sender(source, gateway, NO_NEXT_HEADER, &[]),
    ] {
        dropped(&kernel.sent_by_the_machine(&sent), reason::NODE);
    }
}

/// An address behind the router of the outside card's link.
const FAR: &str = "2001:db8:ffff::7";

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_a_machine_sends_to_the_outside_goes_into_the_host() {
    let mut kernel = Kernel::new();
    let source = global(SENDER);
    let far = address(FAR);
    let outside = [
        echo_from_the_sender(far),
        tcp_from_the_sender(far, 443),
        from_the_sender(source, far, v6::UDP, &udp(40000, 53, b"names")),
        from_the_sender(source, far, NO_NEXT_HEADER, &[]),
        // Another cluster's machines are the outside too, and so is what
        // is beside a translator's prefix and not under it.
        echo_from_the_sender(address("fd5a:172b:2::aff:fe40:3")),
        echo_from_the_sender(address("64:ff9b:2::c000:201")),
    ];
    // The host has not asked for the router's hardware address yet.
    for sent in &outside {
        into_the_host(&kernel.sent_by_the_machine(sent), sent);
    }
    // And once it knows it.
    host("ip -6 neighbour replace 2001:db8:c::fe lladdr 02:00:00:00:00:fe dev card0 nud permanent");
    for sent in &outside {
        into_the_host(&kernel.sent_by_the_machine(sent), sent);
    }
    assert!(kernel.seen(SENDER).is_some(), "the sender is seen to send");
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_machine_reaches_no_neighbour_on_the_outside_cards_own_link() {
    let mut kernel = Kernel::new();
    // Where the cluster's nodes are: an address of the link, and the
    // router's own.
    for destination in ["2001:db8:c::99", "2001:db8:c::fe"] {
        for sent in [
            echo_from_the_sender(address(destination)),
            tcp_from_the_sender(address(destination), 22),
        ] {
            dropped(&kernel.sent_by_the_machine(&sent), reason::NO_WAY_OUT);
        }
    }
    // Whether or not the host knows the neighbour's hardware address.
    host("ip -6 neighbour replace 2001:db8:c::99 lladdr 02:00:00:00:00:99 dev card0 nud permanent");
    dropped(
        &kernel.sent_by_the_machine(&echo_from_the_sender(address("2001:db8:c::99"))),
        reason::NO_WAY_OUT,
    );
    // A neighbour the host reaches through a router of that link is not on
    // the link.
    host("ip -6 route add 2001:db8:c:0:8000::/65 via 2001:db8:c::fe dev card0");
    let sent = echo_from_the_sender(address("2001:db8:c:0:8000::99"));
    into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_machine_reaches_no_address_of_the_host() {
    let mut kernel = Kernel::new();
    host("ip -6 address add 2001:db8:a::1/128 dev lo nodad");
    the_host_takes("local 2001:db8:a::1");
    for destination in [
        "2001:db8:c::1",
        "2001:db8:e::1",
        "2001:db8:a::1",
        // The address every router of a link answers to: the host's own
        // while it forwards.
        "2001:db8:c::",
    ] {
        for sent in [
            echo_from_the_sender(address(destination)),
            tcp_from_the_sender(address(destination), 22),
        ] {
            dropped(&kernel.sent_by_the_machine(&sent), reason::NODE);
        }
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_the_host_has_no_route_for_does_not_leave() {
    let mut kernel = Kernel::new();
    let sent = echo_from_the_sender(address(FAR));
    into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
    host("ip -6 route del default via 2001:db8:c::fe dev card0");
    dropped(&kernel.sent_by_the_machine(&sent), reason::NODE);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_the_host_would_send_another_way_does_not_leave() {
    let mut kernel = Kernel::new();
    host(
        "ip -6 route add unreachable 2001:db8:bad1::/48
        ip -6 route add prohibit 2001:db8:bad2::/48
        ip -6 route add blackhole 2001:db8:bad3::/48",
    );
    for destination in [
        // Out of another card, through a router and to a neighbour.
        "2001:db8:d::7",
        "2001:db8:e::99",
        "2001:db8:bad1::7",
        "2001:db8:bad2::7",
        "2001:db8:bad3::7",
    ] {
        dropped(
            &kernel.sent_by_the_machine(&echo_from_the_sender(address(destination))),
            reason::NO_WAY_OUT,
        );
    }
    // The outside card is the one the worker names, whichever routes the
    // host has.
    kernel.ipv6(&Config6 {
        outside: OTHER_CARD,
        ..ON
    });
    let sent = echo_from_the_sender(address("2001:db8:d::7"));
    into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
    dropped(
        &kernel.sent_by_the_machine(&echo_from_the_sender(address(FAR))),
        reason::NO_WAY_OUT,
    );
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn nothing_leaves_a_host_that_does_not_forward_what_the_machines_send() {
    let mut kernel = Kernel::new();
    let sent = echo_from_the_sender(address(FAR));
    into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
    // Then the host's own addresses cannot be told from the outside, and
    // the answer is the one for them.
    host("echo 0 > /proc/sys/net/ipv6/conf/machines0/forwarding");
    dropped(&kernel.sent_by_the_machine(&sent), reason::NODE);
    dropped(
        &kernel.sent_by_the_machine(&echo_from_the_sender(address("2001:db8:c::99"))),
        reason::NODE,
    );
    // A machine still reaches its neighbours: the host forwards none of that.
    redirected(
        &kernel.sent_by_the_machine(&echo_from_the_sender(global(NEIGHBOUR))),
        NEIGHBOURS_TAP,
    );
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn nothing_leaves_a_worker_with_no_outside_card() {
    let mut kernel = Kernel::new();
    kernel.ipv6(&Config6 { outside: 0, ..ON });
    for destination in [FAR, "2001:db8:c::99", "2001:db8:d::7"] {
        dropped(
            &kernel.sent_by_the_machine(&echo_from_the_sender(address(destination))),
            reason::NO_WAY_OUT,
        );
    }
    redirected(
        &kernel.sent_by_the_machine(&echo_from_the_sender(global(NEIGHBOUR))),
        NEIGHBOURS_TAP,
    );
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_is_never_outside_does_not_go_into_the_host() {
    let mut kernel = Kernel::new();
    // Routes that would take each of them out of the card, were the routes
    // asked.
    host(
        "ip -6 route add ::/96 via 2001:db8:c::fe dev card0
        ip -6 route add ::ffff:0:0/96 via 2001:db8:c::fe dev card0",
    );
    for destination in [
        v6::link_local(GATEWAY),
        v6::link_local(NEIGHBOUR),
        address("fe80::1"),
        address("::1"),
        v6::UNSPECIFIED,
        address("::ffff:192.0.2.1"),
        address("::192.0.2.1"),
        // An IPv4 address as a translator takes it, under the prefix every
        // translator may have and under the one kept for a site's own: the
        // host's default route would take each out of the card.
        address("64:ff9b::c000:201"),
        address("64:ff9b::a00:5"),
        address("64:ff9b:1::c000:201"),
        address("64:ff9b:1:abcd::a00:5"),
    ] {
        for sent in [
            echo_from_the_sender(destination),
            tcp_from_the_sender(destination, 22),
        ] {
            dropped(&kernel.sent_by_the_machine(&sent), reason::NODE);
        }
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_rule_for_ipv4_addresses_is_not_walked_around_through_a_translator() {
    let mut kernel = Kernel::new();
    // The network lets its machines reach everything but 10.0.0.0/8.
    kernel.egress(
        SENDER,
        rules(&[
            rule(false, ([10, 0, 0, 0], 8), protocol::ANY, EVERY_PORT),
            rule(true, EVERYWHERE, protocol::ANY, EVERY_PORT),
        ]),
    );
    // 10.0.0.5 as a translator takes it, under either prefix: the rule for
    // every address would let it out.
    for destination in ["64:ff9b::a00:5", "64:ff9b:1::a00:5"] {
        for sent in [
            echo_from_the_sender(address(destination)),
            tcp_from_the_sender(address(destination), 443),
        ] {
            let run = kernel.sent_by_the_machine(&sent);
            dropped(&run, reason::NODE);
            assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
        }
    }
    let sent = tcp_from_the_sender(address(FAR), 443);
    into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_the_worker_says_no_machine_reaches_does_not_go_into_the_host() {
    let mut kernel = Kernel::new();
    // Nodes the host reaches through the outside card's router: one in
    // another subnet, and one of the card's own subnet where the card was
    // given no more than its address and the router is the way to the rest.
    host("ip -6 route add 2001:db8:c:0:8000::/65 via 2001:db8:c::fe dev card0");
    let nodes = [address("2001:db8:b::10"), address("2001:db8:c:0:8000::99")];
    let sent_to = |node: Address6| {
        [
            echo_from_the_sender(node),
            tcp_from_the_sender(node, 22),
            from_the_sender(global(SENDER), node, v6::UDP, &udp(40000, 4789, b"")),
        ]
    };
    // While the worker names nothing the route alone decides, and it leaves
    // by the card through the router.
    for node in nodes {
        for sent in sent_to(node) {
            into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
        }
    }
    // The nodes' subnet, and the link of the card's own address.
    kernel.never("2001:db8:b::/48");
    kernel.never("2001:db8:c::/64");
    for node in nodes {
        for sent in sent_to(node) {
            let run = kernel.sent_by_the_machine(&sent);
            dropped(&run, reason::NODE);
            assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
        }
    }
    // The rest of the outside is reached as before.
    for sent in sent_to(address(FAR)) {
        into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_prefix_never_reached_holds_what_is_under_it_and_nothing_beside_it() {
    let mut kernel = Kernel::new();
    let reached = |kernel: &mut Kernel, destination: &str| {
        let sent = tcp_from_the_sender(address(destination), 443);
        let run = kernel.sent_by_the_machine(&sent);
        match run.trace.reason {
            reason::NODE => false,
            _ => {
                into_the_host(&run, &sent);
                true
            }
        }
    };
    // A prefix that ends within a byte.
    kernel.never("2001:db8:5:8::/61");
    for (destination, passes) in [
        ("2001:db8:5:7:ffff:ffff:ffff:ffff", true),
        ("2001:db8:5:8::", false),
        ("2001:db8:5:b::1", false),
        ("2001:db8:5:f:ffff:ffff:ffff:ffff", false),
        ("2001:db8:5:10::", true),
    ] {
        assert_eq!(reached(&mut kernel, destination), passes, "{destination}");
    }
    // One address, and its neighbours on either side.
    kernel.never("2001:db8:aaaa::5/128");
    for (destination, passes) in [
        ("2001:db8:aaaa::4", true),
        ("2001:db8:aaaa::5", false),
        ("2001:db8:aaaa::6", true),
        ("2001:db8:aaaa:0:8000::5", true),
    ] {
        assert_eq!(reached(&mut kernel, destination), passes, "{destination}");
    }
    // A prefix within a prefix: the longest that holds an address is the
    // one found for it, and each holds its own.
    kernel.never("2001:db8:7000::/36");
    kernel.never("2001:db8:7abc::/48");
    kernel.never("2001:db8:7abc:1::1/128");
    for (destination, passes) in [
        ("2001:db8:6fff:ffff::1", true),
        ("2001:db8:7000::1", false),
        ("2001:db8:7abc::1", false),
        ("2001:db8:7abc:1::1", false),
        ("2001:db8:7abc:1::2", false),
        ("2001:db8:7fff:ffff::1", false),
        ("2001:db8:8000::1", true),
    ] {
        assert_eq!(reached(&mut kernel, destination), passes, "{destination}");
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn an_address_under_the_clusters_prefix_is_a_machines_whatever_the_worker_names() {
    let mut kernel = Kernel::new();
    // Where the machines' prefix is the outside card's own link, the worker
    // names that link as it does every link of the card: the machines under
    // it are still reached as machines are, and what is no machine's has
    // no route, as before.
    kernel.never("fd5a:172b:1::/64");
    kernel.never_under(&global(NEIGHBOUR), 128);
    kernel.never_under(&global(REMOTE), 128);
    let sent = tcp_from_the_sender(global(NEIGHBOUR), 443);
    let run = kernel.sent_by_the_machine(&sent);
    redirected(&run, NEIGHBOURS_TAP);
    delivered(&run, &sent, NEIGHBOUR, 1);
    let sent = tcp_from_the_sender(global(REMOTE), 443);
    wrapped_to(
        &kernel.sent_by_the_machine(&sent),
        OTHER_WORKER,
        wrapped::NORMAL,
    );
    for destination in [global(NOBODY), address("fd5a:172b:1::1")] {
        dropped(
            &kernel.sent_by_the_machine(&tcp_from_the_sender(destination, 443)),
            reason::NO_ROUTE,
        );
    }
    dropped(
        &kernel.sent_by_the_machine(&tcp_from_the_sender(global(FOREIGN), 443)),
        reason::OTHER_NETWORK,
    );
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn where_a_cloud_answers_its_instances_no_machine_asks() {
    let mut kernel = Kernel::new();
    // AWS's metadata, names and time over IPv6. From a machine each would
    // leave by the card as the worker's own asking.
    let services = ["fd00:ec2::254", "fd00:ec2::253", "fd00:ec2::123"];
    for service in services {
        let sent = tcp_from_the_sender(address(service), 80);
        into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
    }
    // What every worker names before anything its operator does.
    for (prefix, length) in v6::NEVER {
        kernel.never_under(&prefix, length);
    }
    for service in services
        .into_iter()
        .chain(["fd00:ec2::", "fd00:ec2:ffff:ffff:ffff:ffff:ffff:ffff"])
    {
        let service = address(service);
        for sent in [
            echo_from_the_sender(service),
            tcp_from_the_sender(service, 80),
            from_the_sender(global(SENDER), service, v6::UDP, &udp(40000, 53, b"names")),
            from_the_sender(global(SENDER), service, v6::UDP, &udp(40000, 123, b"time")),
        ] {
            dropped(&kernel.sent_by_the_machine(&sent), reason::NODE);
        }
    }
    // No other unique local address is refused for being one: a cluster on
    // a site's own link reaches its site.
    for beside in ["fd00:ec1:ffff::254", "fd00:ec3::254", "fd12:3456:789a::1"] {
        let sent = tcp_from_the_sender(address(beside), 80);
        into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_net_let_out_nothing_sends_nothing_to_the_outside() {
    let mut kernel = Kernel::new();
    let far = address(FAR);
    let mut nothing = rules(&[]);
    nothing.verdict = verdict::NOTHING;
    kernel.egress(SENDER, nothing);
    for sent in [echo_from_the_sender(far), tcp_from_the_sender(far, 443)] {
        dropped(&kernel.sent_by_the_machine(&sent), reason::EGRESS);
    }
    // Before the worker wrote what the net lets out, it lets out nothing.
    kernel.no_egress_yet(SENDER);
    dropped(
        &kernel.sent_by_the_machine(&tcp_from_the_sender(far, 443)),
        reason::EGRESS,
    );
    // Its neighbours are not the outside, as over IPv4.
    redirected(
        &kernel.sent_by_the_machine(&echo_from_the_sender(global(NEIGHBOUR))),
        NEIGHBOURS_TAP,
    );
}

const EVERYWHERE: (Address, u8) = ([0; 4], 0);
const EVERY_PORT: (u16, u16) = (0, u16::MAX);

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_rule_for_every_address_decides_what_leaves_over_ipv6() {
    let mut kernel = Kernel::new();
    let source = global(SENDER);
    let far = address(FAR);
    kernel.egress(
        SENDER,
        rules(&[
            rule(false, EVERYWHERE, protocol::TCP, (25, 25)),
            rule(true, EVERYWHERE, protocol::ANY, EVERY_PORT),
        ]),
    );
    dropped(
        &kernel.sent_by_the_machine(&tcp_from_the_sender(far, 25)),
        reason::EGRESS,
    );
    for sent in [
        tcp_from_the_sender(far, 443),
        tcp_from_the_sender(far, 24),
        tcp_from_the_sender(far, 26),
        from_the_sender(source, far, v6::UDP, &udp(40000, 25, b"")),
        echo_from_the_sender(far),
    ] {
        into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
    }

    // A span of ports of one protocol, and nothing else.
    kernel.egress(
        SENDER,
        rules(&[rule(true, EVERYWHERE, protocol::UDP, (53, 54))]),
    );
    for port in [53, 54] {
        let sent = from_the_sender(source, far, v6::UDP, &udp(40000, port, b"names"));
        into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
    }
    for sent in [
        from_the_sender(source, far, v6::UDP, &udp(40000, 52, b"names")),
        from_the_sender(source, far, v6::UDP, &udp(40000, 55, b"names")),
        tcp_from_the_sender(far, 53),
        echo_from_the_sender(far),
        // A datagram that ends before its ports: none was read.
        from_the_sender(source, far, v6::UDP, &[0x9c]),
    ] {
        dropped(&kernel.sent_by_the_machine(&sent), reason::EGRESS);
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_rule_for_icmp_is_one_for_icmpv6() {
    let mut kernel = Kernel::new();
    let far = address(FAR);
    kernel.egress(
        SENDER,
        rules(&[rule(true, EVERYWHERE, protocol::ICMP, EVERY_PORT)]),
    );
    let sent = echo_from_the_sender(far);
    into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
    dropped(
        &kernel.sent_by_the_machine(&tcp_from_the_sender(far, 443)),
        reason::EGRESS,
    );
    kernel.egress(
        SENDER,
        rules(&[
            rule(false, EVERYWHERE, protocol::ICMP, EVERY_PORT),
            rule(true, EVERYWHERE, protocol::ANY, EVERY_PORT),
        ]),
    );
    dropped(&kernel.sent_by_the_machine(&sent), reason::EGRESS);
    let sent = tcp_from_the_sender(far, 443);
    into_the_host(&kernel.sent_by_the_machine(&sent), &sent);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_rule_for_some_addresses_says_nothing_of_ipv6() {
    let mut kernel = Kernel::new();
    let far = address(FAR);
    let outside = [
        echo_from_the_sender(far),
        tcp_from_the_sender(far, 443),
        from_the_sender(global(SENDER), far, v6::UDP, &udp(40000, 53, b"names")),
    ];
    for list in [
        // Over IPv4 a packet no rule matches leaves; over IPv6 a net with
        // rules is let out only by a rule that speaks of every address.
        &[][..],
        &[rule(
            true,
            ([203, 0, 113, 0], 24),
            protocol::ANY,
            EVERY_PORT,
        )][..],
        &[rule(true, ([0, 0, 0, 0], 1), protocol::ANY, EVERY_PORT)][..],
        &[
            rule(false, ([10, 0, 0, 0], 8), protocol::ANY, EVERY_PORT),
            rule(true, ([128, 0, 0, 0], 1), protocol::ANY, EVERY_PORT),
        ][..],
    ] {
        kernel.egress(SENDER, rules(list));
        for sent in &outside {
            dropped(&kernel.sent_by_the_machine(sent), reason::EGRESS);
        }
    }
    // A rule for some addresses does not stand in the way of a later one
    // for all, either.
    kernel.egress(
        SENDER,
        rules(&[
            rule(false, ([128, 0, 0, 0], 1), protocol::ANY, EVERY_PORT),
            rule(true, EVERYWHERE, protocol::ANY, EVERY_PORT),
        ]),
    );
    for sent in &outside {
        into_the_host(&kernel.sent_by_the_machine(sent), sent);
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn under_rules_a_packet_whose_ports_cannot_be_read_does_not_leave() {
    let mut kernel = Kernel::new();
    let source = global(SENDER);
    let far = address(FAR);
    // A TCP segment for port 25 behind eight bytes of hop-by-hop options,
    // behind a fragment header, and behind a destination options header;
    // then what carries no ports at all.
    let mut behind_options = vec![v6::TCP, 0, 1, 4, 0, 0, 0, 0];
    behind_options.extend_from_slice(&tcp(40000, 25));
    let mut fragment = vec![v6::TCP, 0, 0, 1, 0, 0, 0, 7];
    fragment.extend_from_slice(&tcp(40000, 25));
    let unreadable = [
        from_the_sender(source, far, HOP_BY_HOP, &behind_options),
        from_the_sender(source, far, 44, &fragment),
        from_the_sender(source, far, 60, &behind_options),
        from_the_sender(source, far, 50, &[0; 16]),
        from_the_sender(source, far, 47, &[0; 16]),
        from_the_sender(source, far, NO_NEXT_HEADER, &[]),
    ];
    // Even the rule that lets everything out of every port lets out only
    // what it can tell from what an earlier rule might have kept in.
    for list in [
        &[rule(true, EVERYWHERE, protocol::ANY, EVERY_PORT)][..],
        &[
            rule(false, EVERYWHERE, protocol::TCP, (25, 25)),
            rule(true, EVERYWHERE, protocol::ANY, EVERY_PORT),
        ][..],
    ] {
        kernel.egress(SENDER, rules(list));
        for sent in &unreadable {
            dropped(&kernel.sent_by_the_machine(sent), reason::EGRESS);
        }
    }
    // A net let out everything is asked nothing.
    let mut everything = rules(&[]);
    everything.verdict = verdict::EVERYTHING;
    kernel.egress(SENDER, everything);
    for sent in &unreadable {
        into_the_host(&kernel.sent_by_the_machine(sent), sent);
    }
    // And between machines no rule is asked, as over IPv4.
    kernel.egress(SENDER, rules(&[]));
    let sent = from_the_sender(source, global(NEIGHBOUR), HOP_BY_HOP, &behind_options);
    redirected(&kernel.sent_by_the_machine(&sent), NEIGHBOURS_TAP);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_the_host_sends_a_machine_here_arrives_at_its_tap() {
    let mut kernel = Kernel::new();
    let neighbour = global(NEIGHBOUR);
    for source in [
        // From outside, routed by the host; the worker's own.
        address(FAR),
        global(GATEWAY),
        address("2001:db8:c::1"),
    ] {
        for sent in [
            from_the_host(
                source,
                neighbour,
                v6::ICMP6,
                &echo(&source, &neighbour, kind::ECHO_REQUEST),
            ),
            from_the_host(source, neighbour, v6::TCP, &tcp(443, 40000)),
        ] {
            let run = kernel.sent_by_this_host(&sent);
            redirected(&run, NEIGHBOURS_TAP);
            // The host lowered the hop limit of what it routed already.
            delivered(&run, &sent, NEIGHBOUR, 0);
        }
    }
    assert!(
        kernel.seen(NEIGHBOUR).is_some(),
        "the neighbour is seen to be sent to"
    );
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn the_host_reaches_no_machine_on_another_worker() {
    let mut kernel = Kernel::new();
    let before = kernel.counted(reason::NO_ROUTE);
    let mut sent_to_another = 0;
    for source in [address(FAR), global(GATEWAY)] {
        for machine in [REMOTE, MOVED, FOREIGN_REMOTE] {
            let sent = from_the_host(source, global(machine), v6::TCP, &tcp(443, 40000));
            let run = kernel.sent_by_this_host(&sent);
            // Nothing goes to the tunnel: the worker there takes only what
            // a machine sent a machine, and would drop it unseen from here.
            assert_eq!(run.action, DROPPED);
            assert_eq!(
                run.trace,
                Trace {
                    action: DROPPED as u32,
                    reason: reason::NO_ROUTE,
                    ..Trace::default()
                }
            );
            assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
            sent_to_another += 1;
        }
    }
    assert_eq!(kernel.counted(reason::NO_ROUTE), before + sent_to_another);
    for machine in [REMOTE, MOVED, FOREIGN_REMOTE] {
        assert_eq!(kernel.seen(machine), None);
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_the_host_sends_to_no_machine_has_no_route() {
    let mut kernel = Kernel::new();
    let source = address(FAR);
    for destination in [
        global(NOBODY),
        global(GATEWAY),
        address("fd5a:172b:1::1"),
        address("fd5a:172b:1:0:1c2f:8a11:9d0e:77aa"),
        // The same identifier under another prefix; what the host says to
        // the link itself.
        address("fd5a:172b:2::aff:fe40:3"),
        address("2001:db8::3"),
        v6::link_local(NEIGHBOUR),
        address("ff02::1"),
        address("ff02::16"),
    ] {
        let sent = from_the_host(source, destination, v6::TCP, &tcp(443, 40000));
        dropped(&kernel.sent_by_this_host(&sent), reason::NO_ROUTE);
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_machines_address_from_the_hosts_side_is_no_machines() {
    let mut kernel = Kernel::new();
    let neighbour = global(NEIGHBOUR);
    for source in [
        // A machine of the receiver's network here, and the receiver's own.
        global(SENDER),
        global(NEIGHBOUR),
        // One of its network on another worker, and one that moved.
        global(REMOTE),
        global(MOVED),
        // Those of another network, here and elsewhere.
        global(FOREIGN),
        global(FOREIGN_REMOTE),
    ] {
        for destination in [neighbour, global(REMOTE), address(FAR)] {
            let sent = from_the_host(source, destination, v6::TCP, &tcp(443, 40000));
            let run = kernel.sent_by_this_host(&sent);
            dropped(&run, reason::MACHINES_ADDRESS_FROM_OUTSIDE);
            assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
        }
    }
    assert_eq!(kernel.seen(NEIGHBOUR), None);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn an_address_under_the_prefix_that_is_no_machines_is_the_outsides() {
    let mut kernel = Kernel::new();
    let neighbour = global(NEIGHBOUR);
    // Where the prefix is the outside card's own link: the link's router,
    // the address every router of it answers to, an address a host of it
    // made for itself, and one made as a machine's is that no machine of
    // the cluster has.
    for source in [
        address("fd5a:172b:1::1"),
        address("fd5a:172b:1::"),
        address("fd5a:172b:1:0:1c2f:8a11:9d0e:77aa"),
        global(NOBODY),
    ] {
        // What the router says of a packet too big for its way on is from
        // its own address on the link.
        let mut too_big = vec![0, 0, 0x05, 0x00];
        too_big.extend_from_slice(&ipv6(
            neighbour,
            address(FAR),
            v6::TCP,
            63,
            &tcp(40000, 443),
        ));
        for sent in [
            from_the_host(source, neighbour, v6::TCP, &tcp(443, 40000)),
            from_the_host(
                source,
                neighbour,
                v6::ICMP6,
                &icmp6(&source, &neighbour, kind::TOO_BIG, 0, &too_big),
            ),
        ] {
            let run = kernel.sent_by_this_host(&sent);
            redirected(&run, NEIGHBOURS_TAP);
            delivered(&run, &sent, NEIGHBOUR, 0);
        }
        // It reaches a machine here as the outside does, and no other.
        for destination in [global(REMOTE), global(NOBODY), address(FAR)] {
            let sent = from_the_host(source, destination, v6::TCP, &tcp(443, 40000));
            dropped(&kernel.sent_by_this_host(&sent), reason::NO_ROUTE);
        }
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_frame_from_the_host_cut_short_is_dropped_as_short() {
    let mut kernel = Kernel::new();
    let source = address(FAR);
    let whole = from_the_host(source, global(NEIGHBOUR), v6::TCP, &tcp(443, 40000));
    for length in [ETHERNET, ETHERNET + 8, CARRIED - 1] {
        match kernel.tried(Program::FromThisHost, &whole[..length], &SkBuff::default()) {
            Ok(run) => dropped(&run, reason::SHORT),
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
                eprintln!(
                    "this kernel's test runner takes no IPv6 frame of {length} bytes ({error}): not tried here"
                );
            }
            Err(error) => panic!("BPF_PROG_TEST_RUN: {error}"),
        }
    }
    let mut another_version = whole.clone();
    another_version[ETHERNET] = 0x45;
    dropped(&kernel.sent_by_this_host(&another_version), reason::SHORT);
    // A packet that ends with its header is whole.
    redirected(&kernel.sent_by_this_host(&whole[..CARRIED]), NEIGHBOURS_TAP);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_frame_cut_short_is_dropped_as_short() {
    let mut kernel = Kernel::new();
    let gateway = v6::link_local(GATEWAY);
    let solicitation = Solicitation::of(v6::link_local(SENDER), gateway).frame();
    let asking = Asking {
        option: false,
        ..Asking::from(v6::link_local(SENDER))
    }
    .frame();
    let echo = echo_from_the_sender(global(NEIGHBOUR));
    // Each frame cut at and within each of its headers: before the IPv6
    // header ends, before the ICMPv6 header ends, and before what the two
    // solicitations must carry ends.
    for (whole, lengths) in [
        (&echo, &[ETHERNET, ETHERNET + 1, CARRIED - 1][..]),
        (&echo, &[CARRIED, CARRIED + 3][..]),
        (&asking, &[CARRIED, CARRIED + 4, CARRIED + 7][..]),
        (
            &solicitation,
            &[CARRIED, CARRIED + 4, CARRIED + 8, CARRIED + 23][..],
        ),
    ] {
        for &length in lengths {
            let cut = &whole[..length];
            match kernel.tried(Program::AtTheMachine, cut, &from(LOOPBACK)) {
                Ok(run) => dropped(&run, reason::SHORT),
                Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
                    assert!(length < CARRIED, "a whole IPv6 header is taken: {error}");
                    eprintln!(
                        "this kernel's test runner takes no IPv6 frame of {length} bytes ({error}): not tried here"
                    );
                }
                Err(error) => panic!("BPF_PROG_TEST_RUN: {error}"),
            }
        }
    }
    // A solicitation whose packet says it carries less than a solicitation,
    // whatever the frame goes on to hold.
    for (whole, says) in [(&solicitation, 23u16), (&asking, 7u16)] {
        let mut lying = whole.clone();
        lying[ETHERNET + 4..ETHERNET + 6].copy_from_slice(&says.to_be_bytes());
        dropped(&kernel.sent_by_the_machine(&lying), reason::SHORT);
    }
    // What is whole is not short: the two answers, and an echo that ends
    // with its ICMPv6 header.
    redirected(&kernel.sent_by_the_machine(&asking), LOOPBACK);
    redirected(
        &kernel.sent_by_the_machine(&solicitation[..CARRIED + 24]),
        LOOPBACK,
    );
    redirected(
        &kernel.sent_by_the_machine(&echo[..CARRIED + 4]),
        NEIGHBOURS_TAP,
    );
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_frame_that_says_ipv6_and_holds_another_version_is_dropped_as_short() {
    let mut kernel = Kernel::new();
    for version in [0x40, 0x50, 0x70, 0x00] {
        let mut sent = echo_from_the_sender(global(NEIGHBOUR));
        sent[ETHERNET] = version;
        dropped(&kernel.sent_by_the_machine(&sent), reason::SHORT);
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_frame_from_a_device_that_is_no_machines_tap_is_dropped() {
    let mut kernel = Kernel::new();
    let sent = echo_from_the_sender(global(NEIGHBOUR));
    let run = kernel.run(Program::AtTheMachine, &sent, &from(DEVICE));
    dropped(&run, reason::NO_TAP);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn each_drop_is_counted_under_its_reason() {
    let mut kernel = Kernel::new();
    let before = kernel.counts();
    let own = v6::link_local(SENDER);
    let mut ran_out = echo_from_the_sender(global(NEIGHBOUR));
    ran_out[HOP_LIMIT] = 1;
    for (sent, why) in [
        (
            Solicitation::of(v6::UNSPECIFIED, own).frame(),
            reason::NEIGHBOURS,
        ),
        (echo_from_the_sender(address("ff02::1")), reason::NEIGHBOURS),
        (ran_out, reason::HOP_LIMIT),
        (echo_from_the_sender(global(FOREIGN)), reason::OTHER_NETWORK),
    ] {
        dropped(&kernel.sent_by_the_machine(&sent), why);
    }
    // What is answered or delivered is counted under no reason.
    redirected(
        &kernel.sent_by_the_machine(&Asking::from(own).frame()),
        LOOPBACK,
    );
    redirected(
        &kernel.sent_by_the_machine(&echo_from_the_sender(global(NEIGHBOUR))),
        NEIGHBOURS_TAP,
    );
    let mut wanted = before;
    wanted[reason::NEIGHBOURS as usize] += 2;
    wanted[reason::HOP_LIMIT as usize] += 1;
    wanted[reason::OTHER_NETWORK as usize] += 1;
    assert_eq!(kernel.counts(), wanted);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_a_machine_elsewhere_sends_a_machine_here_arrives_at_its_tap() {
    let mut kernel = Kernel::new();
    let source = global(REMOTE);
    let neighbour = global(NEIGHBOUR);
    let echo = frame(
        hardware(GATEWAY),
        hardware(REMOTE),
        ETHERNET_IPV6,
        &ipv6(
            source,
            neighbour,
            v6::ICMP6,
            v6::HOP_LIMIT - 1,
            &echo(&source, &neighbour, kind::ECHO_REQUEST),
        ),
    );
    // Wrapped by the worker the sender is on, or sent on by the one the
    // receiver was on before it moved here.
    for (wrapper, wrapping) in [
        (OTHER_WORKER, wrapped::NORMAL),
        (NEW_WORKER, wrapped::SENT_ON),
    ] {
        for sent in [&echo, &from_elsewhere(REMOTE, NEIGHBOUR)] {
            let run = kernel.sent_by_another_host(sent, wrapper, wrapping);
            redirected(&run, NEIGHBOURS_TAP);
            // The gateway where it was wrapped was the router between the
            // two, and lowered the hop limit there.
            delivered(&run, sent, NEIGHBOUR, 0);
        }
    }
    assert!(
        kernel.seen(NEIGHBOUR).is_some(),
        "the neighbour is seen to be sent to"
    );
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_no_worker_wrapped_is_not_taken() {
    let mut kernel = Kernel::new();
    let sent = from_elsewhere(REMOTE, NEIGHBOUR);
    for wrapper in [
        // No host of the cluster, an ingress node, this host itself, and no
        // address at all.
        [192, 168, 0, 99],
        INGRESS,
        THIS_HOST,
        [0; 4],
    ] {
        for wrapping in [wrapped::NORMAL, wrapped::SENT_ON, wrapped::PUBLIC] {
            let run = kernel.sent_by_another_host(&sent, wrapper, wrapping);
            dropped(&run, reason::UNKNOWN_SOURCE);
            assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
        }
    }
    assert_eq!(kernel.seen(NEIGHBOUR), None);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_no_tunnel_carried_is_not_taken() {
    let mut kernel = Kernel::new();
    // With tracing off the program asks the kernel what the tunnel said of
    // the frame, which is nothing of a frame no tunnel carried; and it
    // writes no trace, so the count says why.
    kernel.config(&Config { flags: 0, ..TRACED });
    let before = kernel.counted(reason::NOT_WRAPPED);
    let sent = from_elsewhere(REMOTE, NEIGHBOUR);
    let run = kernel.sent_by_another_host(&sent, OTHER_WORKER, wrapped::NORMAL);
    assert_eq!(run.action, DROPPED);
    assert_eq!(run.trace, UNTOUCHED);
    assert_eq!(run.packet, sent);
    assert_eq!(kernel.counted(reason::NOT_WRAPPED), before + 1);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn only_what_was_wrapped_as_between_machines_is_taken() {
    let mut kernel = Kernel::new();
    let sent = from_elsewhere(REMOTE, NEIGHBOUR);
    for wrapping in [
        wrapped::PUBLIC,
        wrapped::LEFT,
        wrapped::SCOPED,
        wrapped::SCOPED_SENT_ON,
        wrapped::FABRIC,
        0,
        8,
        u32::MAX,
    ] {
        let run = kernel.sent_by_another_host(&sent, OTHER_WORKER, wrapping);
        dropped(&run, reason::NOT_IPV4);
        assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
    }
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_machine_of_another_network_is_not_reached_from_elsewhere() {
    let mut kernel = Kernel::new();
    for (by, to) in [
        (FOREIGN_REMOTE, NEIGHBOUR),
        (REMOTE, FOREIGN),
        (FOREIGN_REMOTE, MOVED),
    ] {
        for wrapping in [wrapped::NORMAL, wrapped::SENT_ON] {
            let run = kernel.sent_by_another_host(&from_elsewhere(by, to), OTHER_WORKER, wrapping);
            dropped(&run, reason::OTHER_NETWORK);
        }
    }
    // Two machines of the other network reach each other.
    let sent = from_elsewhere(FOREIGN_REMOTE, FOREIGN);
    redirected(
        &kernel.sent_by_another_host(&sent, OTHER_WORKER, wrapped::NORMAL),
        OTHER_NETWORK_TAP,
    );
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn what_is_not_from_a_machine_for_a_machine_has_no_route_from_elsewhere() {
    let mut kernel = Kernel::new();
    let neighbour = global(NEIGHBOUR);
    for source in [
        address(FAR),
        global(GATEWAY),
        global(NOBODY),
        v6::link_local(REMOTE),
        v6::UNSPECIFIED,
        address("fd5a:172b:1::1"),
        // A machine's identifier under another prefix.
        address("fd5a:172b:2::aff:fe40:4"),
    ] {
        let sent = wrapped_from(REMOTE, source, neighbour, &tcp(40000, 443));
        let run = kernel.sent_by_another_host(&sent, OTHER_WORKER, wrapped::NORMAL);
        dropped(&run, reason::NO_ROUTE);
        assert_eq!(run.packet, sent, "a frame dropped is not rewritten");
    }
    for destination in [
        address(FAR),
        global(GATEWAY),
        global(NOBODY),
        v6::link_local(NEIGHBOUR),
        address("fd5a:172b:1::1"),
        address("fd5a:172b:2::aff:fe40:3"),
        address("ff02::1"),
    ] {
        let sent = wrapped_from(REMOTE, global(REMOTE), destination, &tcp(40000, 443));
        for wrapping in [wrapped::NORMAL, wrapped::SENT_ON] {
            dropped(
                &kernel.sent_by_another_host(&sent, OTHER_WORKER, wrapping),
                reason::NO_ROUTE,
            );
        }
    }
    assert_eq!(kernel.seen(NEIGHBOUR), None);
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_packet_for_a_machine_that_moved_is_sent_on_once() {
    let mut kernel = Kernel::new();
    let sent = from_elsewhere(REMOTE, MOVED);
    let run = kernel.sent_by_another_host(&sent, OTHER_WORKER, wrapped::NORMAL);
    wrapped_to(&run, NEW_WORKER, wrapped::SENT_ON);
    assert_eq!(run.packet, sent, "it is sent on as it came");
    // What was sent on already goes nowhere from a worker the machine is
    // not on: two workers that each think it on the other pass it once.
    dropped(
        &kernel.sent_by_another_host(&sent, OTHER_WORKER, wrapped::SENT_ON),
        reason::SENT_ON_TWICE,
    );
}

#[test]
#[ignore = "needs CAP_BPF: ./check runs it with sudo"]
fn a_wrapped_frame_cut_short_is_dropped_as_short() {
    let mut kernel = Kernel::new();
    let whole = from_elsewhere(REMOTE, NEIGHBOUR);
    let mut context = SkBuff::default();
    context.cb[0] = u32::from_be_bytes(OTHER_WORKER);
    context.cb[1] = wrapped::NORMAL;
    for length in [ETHERNET, ETHERNET + 8, CARRIED - 1] {
        match kernel.tried(Program::FromOtherHosts, &whole[..length], &context) {
            Ok(run) => dropped(&run, reason::SHORT),
            Err(error) if error.raw_os_error() == Some(libc::EINVAL) => {
                eprintln!(
                    "this kernel's test runner takes no IPv6 frame of {length} bytes ({error}): not tried here"
                );
            }
            Err(error) => panic!("BPF_PROG_TEST_RUN: {error}"),
        }
    }
    let mut another_version = whole.clone();
    another_version[ETHERNET] = 0x45;
    dropped(
        &kernel.sent_by_another_host(&another_version, OTHER_WORKER, wrapped::NORMAL),
        reason::SHORT,
    );
    // A packet that ends with its header is whole.
    redirected(
        &kernel.sent_by_another_host(&whole[..CARRIED], OTHER_WORKER, wrapped::NORMAL),
        NEIGHBOURS_TAP,
    );
}

/// The tests named, each with its name: one renamed or removed is one this
/// no longer compiles with.
macro_rules! shown_by {
    ($($test:ident),+ $(,)?) => {
        &[$((stringify!($test), $test as fn())),+]
    };
}

/// A property and the tests that show it.
type Shown = (&'static str, &'static [(&'static str, fn())]);

/// What keeps the machines apart over IPv6, and where each is shown.
const ISOLATION: &[Shown] = &[
    (
        "A machine sends only from its own address, on its link and beyond it",
        shown_by![
            a_source_that_is_not_the_machines_own_address_is_dropped,
            a_solicitation_in_another_machines_name_is_dropped,
            a_router_is_asked_for_only_from_the_machines_own_link_local_address,
            a_frame_from_a_device_that_is_no_machines_tap_is_dropped,
        ],
    ),
    (
        "A machine reaches no machine of another network, here or on another worker",
        shown_by![
            a_machine_of_another_network_is_not_reached,
            a_machine_of_another_network_is_not_reached_from_elsewhere,
        ],
    ),
    (
        "No machine is a router to its neighbours",
        shown_by![
            a_machine_is_no_router_and_speaks_for_no_neighbour,
            what_a_machine_sends_to_a_group_reaches_nobody,
        ],
    ),
    (
        "No machine answers for another's address, nor learns which addresses are taken",
        shown_by![
            a_machine_is_no_router_and_speaks_for_no_neighbour,
            the_gateway_answers_for_every_other_address_under_the_prefix,
            a_machine_trying_an_address_is_never_answered,
            a_solicitation_hidden_behind_an_extension_header_is_not_answered,
        ],
    ),
    (
        "A machine reaches no address of the host, and no node on the outside card's link",
        shown_by![
            a_machine_reaches_no_address_of_the_host,
            a_machine_reaches_no_neighbour_on_the_outside_cards_own_link,
            what_is_never_outside_does_not_go_into_the_host,
            what_the_host_would_send_another_way_does_not_leave,
            what_the_host_has_no_route_for_does_not_leave,
            nothing_leaves_a_host_that_does_not_forward_what_the_machines_send,
            nothing_leaves_a_worker_with_no_outside_card,
        ],
    ),
    (
        "A machine reaches no node and nothing of the operator's own network over IPv6, whatever route leads there",
        shown_by![
            what_the_worker_says_no_machine_reaches_does_not_go_into_the_host,
            a_prefix_never_reached_holds_what_is_under_it_and_nothing_beside_it,
            an_address_under_the_clusters_prefix_is_a_machines_whatever_the_worker_names,
            where_a_cloud_answers_its_instances_no_machine_asks,
        ],
    ),
    (
        "A machine opens nothing to the worker at the gateway's address",
        shown_by![a_machine_sends_the_gateway_nothing_but_the_answer_to_an_echo],
    ),
    (
        "A net's egress rules decide what leaves, and a rule for IPv4 addresses lets out nothing",
        shown_by![
            a_net_let_out_nothing_sends_nothing_to_the_outside,
            a_rule_for_every_address_decides_what_leaves_over_ipv6,
            a_rule_for_icmp_is_one_for_icmpv6,
            a_rule_for_some_addresses_says_nothing_of_ipv6,
            a_rule_for_ipv4_addresses_is_not_walked_around_through_a_translator,
            under_rules_a_packet_whose_ports_cannot_be_read_does_not_leave,
        ],
    ),
    (
        "Nothing from the host's side bears a machine's address, whatever else under the prefix is the outside's, and the host reaches only machines here",
        shown_by![
            a_machines_address_from_the_hosts_side_is_no_machines,
            an_address_under_the_prefix_that_is_no_machines_is_the_outsides,
            the_host_reaches_no_machine_on_another_worker,
            what_the_host_sends_to_no_machine_has_no_route,
        ],
    ),
    (
        "Only what a worker wrapped is taken from the tunnel",
        shown_by![
            what_no_worker_wrapped_is_not_taken,
            what_no_tunnel_carried_is_not_taken,
        ],
    ),
    (
        "Only what was wrapped as from a machine for a machine is taken",
        shown_by![
            only_what_was_wrapped_as_between_machines_is_taken,
            what_is_not_from_a_machine_for_a_machine_has_no_route_from_elsewhere,
        ],
    ),
    (
        "A packet is sent on once, and never round",
        shown_by![
            a_packet_for_a_machine_that_moved_is_sent_on_once,
            a_packet_whose_hop_limit_ran_out_goes_no_further,
        ],
    ),
    (
        "With IPv6 off, and for every frame that is not IPv6, the programs before decide as they did",
        shown_by![
            with_ipv6_off_every_frame_is_passed_on,
            what_is_not_ipv6_is_passed_on_by_each_program,
        ],
    ),
];

/// Prints [`ISOLATION`] as a table (`v6 isolation --nocapture`, as any
/// user): what a reader of the programs asks first, and the tests to read
/// for each answer.
#[test]
fn every_isolation_property_names_the_tests_that_show_it() {
    println!("| Over IPv6 | Shown by |");
    println!("| - | - |");
    for (property, tests) in ISOLATION {
        assert!(!tests.is_empty(), "{property}: shown by no test");
        let names: Vec<String> = tests.iter().map(|(name, _)| format!("`{name}`")).collect();
        println!("| {property} | {} |", names.join(", "));
    }
    let mut tests: Vec<&str> = ISOLATION
        .iter()
        .flat_map(|(_, tests)| tests.iter().map(|(name, _)| *name))
        .collect();
    tests.sort_unstable();
    tests.dedup();
    println!();
    println!(
        "{} properties, shown by {} tests.",
        ISOLATION.len(),
        tests.len()
    );
}
