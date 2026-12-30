//! The IPv6 addresses of a net device, and the two answers a worker gives a
//! machine about them.
//!
//! Nothing keeps these addresses: each is the device's IPv4 address written
//! into the interface identifier a Linux guest makes by itself from the
//! device's hardware address, which is that IPv4 address too. So a program
//! holding an IPv6 address finds the IPv4 one in it, and with it everything
//! the maps already say of the device.

use crate::{Address, Hardware, hardware};

pub type Address6 = [u8; 16];

/// The cluster's prefix: the first 64 bits of every machine's address.
pub type Prefix = [u8; 8];

pub const ETHERTYPE: [u8; 2] = [0x86, 0xdd];

/// The next header of ICMPv6.
pub const ICMP6: u8 = 58;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;

/// ICMPv6's kinds the programs tell apart.
pub mod kind {
    pub const TOO_BIG: u8 = 2;
    pub const ECHO_REQUEST: u8 = 128;
    pub const ECHO_REPLY: u8 = 129;
    pub const ROUTER_SOLICITATION: u8 = 133;
    pub const ROUTER_ADVERTISEMENT: u8 = 134;
    pub const NEIGHBOUR_SOLICITATION: u8 = 135;
    pub const NEIGHBOUR_ADVERTISEMENT: u8 = 136;
    pub const REDIRECT: u8 = 137;
}

/// The hop limit of every neighbour discovery packet: one that crossed a
/// router has less, and is no neighbour's.
pub const NEIGHBOURS_HOP_LIMIT: u8 = 255;

pub const UNSPECIFIED: Address6 = [0; 16];

/// `ff02::1`, every node of the link.
pub const ALL_NODES: Address6 = [0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

const LINK_LOCAL: Prefix = [0xfe, 0x80, 0, 0, 0, 0, 0, 0];

/// The interface identifier of the device at `address`: the modified EUI-64
/// of its hardware address `02:00:a:b:c:d`, whose first byte's `02` the
/// modification clears.
pub const fn identifier(address: Address) -> [u8; 8] {
    [
        0, 0, address[0], 0xff, 0xfe, address[1], address[2], address[3],
    ]
}

const fn joined(prefix: &Prefix, identifier: [u8; 8]) -> Address6 {
    [
        prefix[0],
        prefix[1],
        prefix[2],
        prefix[3],
        prefix[4],
        prefix[5],
        prefix[6],
        prefix[7],
        identifier[0],
        identifier[1],
        identifier[2],
        identifier[3],
        identifier[4],
        identifier[5],
        identifier[6],
        identifier[7],
    ]
}

/// The address under the cluster's prefix of the device at `address`.
pub const fn global(prefix: &Prefix, address: Address) -> Address6 {
    joined(prefix, identifier(address))
}

/// The link-local address of the device at `address`. The gateway's is the
/// same on every worker, as its hardware address is.
pub const fn link_local(address: Address) -> Address6 {
    joined(&LINK_LOCAL, identifier(address))
}

/// Whether `address` lies under `prefix`.
#[inline(always)]
pub const fn within(prefix: &Prefix, address: &Address6) -> bool {
    let mut at = 0;
    while at < 8 {
        if address[at] != prefix[at] {
            return false;
        }
        at += 1;
    }
    true
}

/// The IPv4 address written into `address`'s interface identifier, whatever
/// its prefix; none for an identifier no device of a machine has.
#[inline(always)]
pub const fn embedded(address: &Address6) -> Option<Address> {
    if address[8] != 0 || address[9] != 0 || address[11] != 0xff || address[12] != 0xfe {
        return None;
    }
    Some([address[10], address[13], address[14], address[15]])
}

#[inline(always)]
pub const fn is_link_local(address: &Address6) -> bool {
    address[0] == 0xfe && address[1] & 0xc0 == 0x80
}

#[inline(always)]
pub const fn is_multicast(address: &Address6) -> bool {
    address[0] == 0xff
}

/// The prefixes no machine reaches over IPv6 on any cluster, before those
/// its operator names: `fd00:ec2::/32`, where AWS answers an instance over
/// IPv6 for its metadata (`fd00:ec2::254`), names (`fd00:ec2::253`) and
/// time (`fd00:ec2::123`), as it does at `169.254.169.254` over IPv4. What
/// a machine sent there would arrive as the worker's own asking.
pub const NEVER: [(Address6, u8); 1] = [(
    [0xfd, 0x00, 0x0e, 0xc2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    32,
)];

/// Whether `address` is an IPv4 address under a prefix a translator to IPv4
/// takes packets for: `64:ff9b::/96`, the one every such translator may
/// have, or `64:ff9b:1::/48`, kept for those of one site.
#[inline(always)]
pub const fn is_translated(address: &Address6) -> bool {
    if address[0] != 0 || address[1] != 0x64 || address[2] != 0xff || address[3] != 0x9b {
        return false;
    }
    if address[4] == 0 && address[5] == 1 {
        return true;
    }
    let mut at = 4;
    while at < 12 {
        if address[at] != 0 {
            return false;
        }
        at += 1;
    }
    true
}

/// Whether nothing a machine sends to `address` may leave the worker for the
/// outside, wherever the host's routes would take it: the unspecified and
/// loopback addresses, IPv4 addresses written as IPv6 ones (`::/96`,
/// `::ffff:0:0/96`) or put under a translator's prefix (`64:ff9b::/96`,
/// `64:ff9b:1::/48`), link-local and multicast ones. A machine has IPv4, so
/// what has an IPv4 address it reaches over IPv4, where its network's rules
/// name that address: through a translator a rule for IPv4 addresses would
/// be walked around.
#[inline(always)]
pub const fn never_outside(address: &Address6) -> bool {
    if is_link_local(address) || is_multicast(address) || is_translated(address) {
        return true;
    }
    let mut at = 0;
    while at < 10 {
        if address[at] != 0 {
            return false;
        }
        at += 1;
    }
    (address[10] == 0 && address[11] == 0) || (address[10] == 0xff && address[11] == 0xff)
}

/// The bytes of an answer after its Ethernet header: the IPv6 header, then
/// the ICMPv6 message.
pub const IPV6_HEADER: usize = 40;

/// A router advertisement's length after the Ethernet header.
pub const ROUTER_ADVERTISEMENT: usize = IPV6_HEADER + 64;

/// A neighbour advertisement's length after the Ethernet header.
pub const NEIGHBOUR_ADVERTISEMENT: usize = IPV6_HEADER + 32;

/// A neighbour solicitation's length after the Ethernet header.
pub const NEIGHBOUR_SOLICITATION: usize = IPV6_HEADER + 32;

/// The seconds a machine keeps the gateway as its router after one
/// advertisement, the most the field holds: about eighteen hours. The worker
/// advertises again long before.
pub const ROUTER_LIFETIME: u16 = u16::MAX;

/// The hop limit a machine gives what it sends.
pub const HOP_LIMIT: u8 = 64;

const SOURCE_HARDWARE: u8 = 1;
const TARGET_HARDWARE: u8 = 2;
const PREFIX_INFORMATION: u8 = 3;
const MTU_OPTION: u8 = 5;

/// The prefix is for making addresses of, and is not on the link: a machine
/// sends everything to the gateway, as it does over IPv4 with its /32.
const AUTONOMOUS: u8 = 0x40;

/// Router, solicited, override.
const ROUTER_SOLICITED_OVERRIDE: u8 = 0xe0;

const FOREVER: [u8; 4] = [0xff; 4];

const fn copy<const N: usize, const M: usize>(
    mut into: [u8; N],
    at: usize,
    from: &[u8; M],
) -> [u8; N] {
    let mut i = 0;
    while i < M {
        into[at + i] = from[i];
        i += 1;
    }
    into
}

const fn header<const N: usize>(
    mut packet: [u8; N],
    source: &Address6,
    destination: &Address6,
) -> [u8; N] {
    packet[0] = 0x60;
    let length = ((N - IPV6_HEADER) as u16).to_be_bytes();
    packet[4] = length[0];
    packet[5] = length[1];
    packet[6] = ICMP6;
    packet[7] = NEIGHBOURS_HOP_LIMIT;
    packet = copy(packet, 8, source);
    copy(packet, 24, destination)
}

/// `packet` with its ICMPv6 checksum written: the sum of the two addresses,
/// the message's length and ICMPv6's number, and the message, whose checksum
/// field is zero.
#[inline(always)]
const fn summed<const N: usize>(mut packet: [u8; N]) -> [u8; N] {
    let mut sum = (N - IPV6_HEADER) as u32 + ICMP6 as u32;
    let mut at = 8;
    while at + 1 < N {
        sum += u16::from_be_bytes([packet[at], packet[at + 1]]) as u32;
        at += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    let checksum = (!(sum as u16)).to_be_bytes();
    packet[IPV6_HEADER + 2] = checksum[0];
    packet[IPV6_HEADER + 3] = checksum[1];
    packet
}

/// The router advertisement every machine of a cluster is answered with,
/// after the Ethernet header: from the gateway's link-local address to every
/// node, with the gateway's hardware address, the machines' MTU and the
/// cluster's prefix to make an address of. It is the same for every machine,
/// so the worker makes it once and the programs only copy it.
pub const fn router_advertisement(
    prefix: &Prefix,
    gateway: Address,
    mtu: u16,
) -> [u8; ROUTER_ADVERTISEMENT] {
    let mut packet = header(
        [0u8; ROUTER_ADVERTISEMENT],
        &link_local(gateway),
        &ALL_NODES,
    );
    let at = IPV6_HEADER;
    packet[at] = kind::ROUTER_ADVERTISEMENT;
    packet[at + 4] = HOP_LIMIT;
    let lifetime = ROUTER_LIFETIME.to_be_bytes();
    packet[at + 6] = lifetime[0];
    packet[at + 7] = lifetime[1];

    let at = at + 16;
    packet[at] = SOURCE_HARDWARE;
    packet[at + 1] = 1;
    packet = copy(packet, at + 2, &hardware(gateway));

    let at = at + 8;
    packet[at] = MTU_OPTION;
    packet[at + 1] = 1;
    packet = copy(packet, at + 4, &(mtu as u32).to_be_bytes());

    let at = at + 8;
    packet[at] = PREFIX_INFORMATION;
    packet[at + 1] = 4;
    packet[at + 2] = 64;
    packet[at + 3] = AUTONOMOUS;
    packet = copy(packet, at + 4, &FOREVER);
    packet = copy(packet, at + 8, &FOREVER);
    packet = copy(packet, at + 16, prefix);
    summed(packet)
}

/// The answer to a neighbour solicitation, after the Ethernet header: `asked`
/// is at `at`, the gateway's hardware address, said to `to`, the
/// solicitation's source.
#[inline(always)]
pub const fn neighbour_advertisement(
    asked: &Address6,
    at: Hardware,
    to: &Address6,
) -> [u8; NEIGHBOUR_ADVERTISEMENT] {
    let mut packet = header([0u8; NEIGHBOUR_ADVERTISEMENT], asked, to);
    let message = IPV6_HEADER;
    packet[message] = kind::NEIGHBOUR_ADVERTISEMENT;
    packet[message + 4] = ROUTER_SOLICITED_OVERRIDE;
    packet = copy(packet, message + 8, asked);
    packet[message + 24] = TARGET_HARDWARE;
    packet[message + 25] = 1;
    packet = copy(packet, message + 26, &at);
    summed(packet)
}

/// The question whether `asked` is still held on the link, after the
/// Ethernet header: put to the address itself and not to every node that
/// might hold it, as a neighbour asks an address it already knows (RFC 4861,
/// 7.2.2), from `from`, which is at the hardware address `at`. The one that
/// holds `asked` answers `from` there, with no question back.
pub const fn neighbour_solicitation(
    asked: &Address6,
    from: &Address6,
    at: Hardware,
) -> [u8; NEIGHBOUR_SOLICITATION] {
    let mut packet = header([0u8; NEIGHBOUR_SOLICITATION], from, asked);
    let message = IPV6_HEADER;
    packet[message] = kind::NEIGHBOUR_SOLICITATION;
    packet = copy(packet, message + 8, asked);
    packet[message + 24] = SOURCE_HARDWARE;
    packet[message + 25] = 1;
    packet = copy(packet, message + 26, &at);
    summed(packet)
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::net::Ipv6Addr;
    use std::vec::Vec;

    use super::*;

    const PREFIX: Prefix = [0xfd, 0x5a, 0x17, 0x2b, 0x00, 0x01, 0x00, 0x00];
    const GATEWAY: Address = [10, 64, 0, 1];
    const MACHINE: Address = [10, 64, 0, 2];

    fn said(address: Address6) -> std::string::String {
        std::format!("{}", Ipv6Addr::from(address))
    }

    /// The checksum as RFC 4443 has it, written apart from `summed`: zero
    /// over a packet whose checksum is right.
    fn left_over(packet: &[u8]) -> u16 {
        let message = &packet[IPV6_HEADER..];
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&packet[8..40]);
        bytes.extend_from_slice(&(message.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, ICMP6]);
        bytes.extend_from_slice(message);
        let mut sum = 0u32;
        for pair in bytes.chunks(2) {
            sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    #[test]
    fn an_address_is_the_one_a_guest_makes_of_its_hardware_address() {
        assert_eq!(hardware(MACHINE), [0x02, 0x00, 0x0a, 0x40, 0x00, 0x02]);
        assert_eq!(said(link_local(MACHINE)), "fe80::aff:fe40:2");
        assert_eq!(said(global(&PREFIX, MACHINE)), "fd5a:172b:1::aff:fe40:2");
        assert_eq!(said(link_local(GATEWAY)), "fe80::aff:fe40:1");
        assert_eq!(
            said(global(&PREFIX, [192, 168, 255, 254])),
            "fd5a:172b:1::c0ff:fea8:fffe"
        );
    }

    #[test]
    fn the_ipv4_address_is_read_back_out_of_every_address_made() {
        for address in [
            MACHINE,
            GATEWAY,
            [0, 0, 0, 0],
            [255, 255, 255, 255],
            [172, 16, 9, 200],
        ] {
            assert_eq!(embedded(&global(&PREFIX, address)), Some(address));
            assert_eq!(embedded(&link_local(address)), Some(address));
            assert!(within(&PREFIX, &global(&PREFIX, address)));
            assert!(!within(&PREFIX, &link_local(address)));
        }
    }

    #[test]
    fn an_identifier_no_device_has_holds_no_address() {
        for text in [
            "fd5a:172b:1::1",
            "fd5a:172b:1::5054:ff:fe12:3456",
            "fd5a:172b:1:0:200:aff:fe40:2",
            "fd5a:172b:1::aff:ff40:2",
            "fd5a:172b:1::afe:fe40:2",
            "fd5a:172b:1:0:1c2f:8a11:9d0e:77aa",
        ] {
            let address: Ipv6Addr = text.parse().expect("an address");
            assert_eq!(embedded(&address.octets()), None, "{text}");
        }
    }

    #[test]
    fn what_never_leaves_for_the_outside() {
        for text in [
            "::",
            "::1",
            "::ffff:10.64.0.2",
            "::10.64.0.2",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "ff0e::1",
            "64:ff9b::808:808",
            "64:ff9b::",
            "64:ff9b::ffff:ffff",
            "64:ff9b:1::808:808",
            "64:ff9b:1:ffff:ffff:ffff:ffff:ffff",
        ] {
            let address: Ipv6Addr = text.parse().expect("an address");
            assert!(never_outside(&address.octets()), "{text}");
        }
        for text in [
            "2001:4860:4860::8888",
            "fd00::1",
            // Beside the translators' prefixes, not under them.
            "64:ff9b::1:0:0",
            "64:ff9b:0:1::808:808",
            "64:ff9b:2::808:808",
            "64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff",
            "64:ff9c::808:808",
            "164:ff9b::808:808",
            "fec0::1",
            "::1:0:0",
            "100::1",
        ] {
            let address: Ipv6Addr = text.parse().expect("an address");
            assert!(!never_outside(&address.octets()), "{text}");
        }
    }

    #[test]
    fn the_router_advertisement_byte_for_byte() {
        let packet = router_advertisement(&PREFIX, GATEWAY, 1450);
        #[rustfmt::skip]
        let wanted: [u8; ROUTER_ADVERTISEMENT] = [
            // IPv6: 64 bytes of ICMPv6, hop limit 255, fe80::aff:fe40:1 → ff02::1
            0x60, 0, 0, 0, 0, 64, 58, 255,
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x01,
            0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            // router advertisement: hop limit 64, neither managed nor other, lifetime 65535 s
            134, 0, packet[42], packet[43], 64, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0,
            // the gateway's hardware address
            1, 1, 0x02, 0x00, 0x0a, 0x40, 0x00, 0x01,
            // MTU 1450
            5, 1, 0, 0, 0, 0, 0x05, 0xaa,
            // the prefix, /64: autonomous, not on the link, for ever
            3, 4, 64, 0x40, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0,
            0xfd, 0x5a, 0x17, 0x2b, 0x00, 0x01, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(packet, wanted);
        assert_eq!(left_over(&packet), 0);
        assert_ne!([packet[42], packet[43]], [0, 0]);
    }

    #[test]
    fn the_neighbour_advertisement_byte_for_byte() {
        let asked = link_local(GATEWAY);
        let to = link_local(MACHINE);
        let packet = neighbour_advertisement(&asked, hardware(GATEWAY), &to);
        #[rustfmt::skip]
        let wanted: [u8; NEIGHBOUR_ADVERTISEMENT] = [
            0x60, 0, 0, 0, 0, 32, 58, 255,
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x01,
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x02,
            // neighbour advertisement: router, solicited, override
            136, 0, packet[42], packet[43], 0xe0, 0, 0, 0,
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x01,
            // the target's hardware address: the gateway's
            2, 1, 0x02, 0x00, 0x0a, 0x40, 0x00, 0x01,
        ];
        assert_eq!(packet, wanted);
        assert_eq!(left_over(&packet), 0);
    }

    #[test]
    fn the_neighbour_solicitation_byte_for_byte() {
        let asked = link_local(MACHINE);
        let from = link_local(GATEWAY);
        let packet = neighbour_solicitation(&asked, &from, hardware(GATEWAY));
        #[rustfmt::skip]
        let wanted: [u8; NEIGHBOUR_SOLICITATION] = [
            // IPv6: 32 bytes of ICMPv6, hop limit 255, fe80::aff:fe40:1 → fe80::aff:fe40:2
            0x60, 0, 0, 0, 0, 32, 58, 255,
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x01,
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x02,
            // neighbour solicitation, its checksum worked out by hand
            135, 0, 0x54, 0x1b, 0, 0, 0, 0,
            // who has fe80::aff:fe40:2
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x02,
            // the asker's hardware address: the gateway's
            1, 1, 0x02, 0x00, 0x0a, 0x40, 0x00, 0x01,
        ];
        assert_eq!(packet, wanted);
        assert_eq!(left_over(&packet), 0);
    }

    #[test]
    fn a_checksum_is_right_whatever_the_addresses() {
        for last in 0..=255u8 {
            let asked = global(&PREFIX, [10, 64, last, 255 - last]);
            let to = global(&PREFIX, [10, 65, 255 - last, last]);
            assert_eq!(
                left_over(&neighbour_advertisement(&asked, hardware(GATEWAY), &to)),
                0
            );
            assert_eq!(
                left_over(&neighbour_solicitation(&asked, &to, hardware(GATEWAY))),
                0
            );
            let prefix = [0x20, 0x01, 0x0d, 0xb8, last, 0xff, 0xff, last];
            assert_eq!(
                left_over(&router_advertisement(&prefix, [10, last, 0, 1], 1450)),
                0
            );
        }
    }
}
