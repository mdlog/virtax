//! The neighbour advertisement said on the card for a machine that has just
//! come to this worker.
//!
//! Where machines have their own addresses on the card's link, the host
//! answers the link's neighbours for each machine here. A neighbour that
//! learned another worker's card for a machine's address (the link's router,
//! which sent to the worker the machine was on before it moved) goes on
//! sending there until it asks again. So that it sends here at once, the
//! worker says, unasked, that the address is at its card now, to every node
//! of the link, and has what each knows overridden (RFC 4861, 7.2.6).

use std::io;
use std::net::Ipv6Addr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use virtax_network_maps::{Hardware, v6};

/// A neighbour advertisement with its one option, the hardware address the
/// target is at: what follows the IPv6 header.
pub(crate) const ADVERTISEMENT: usize = 32;

/// The flag that has a neighbour put the hardware address said in the place
/// of the one it knows.
const OVERRIDE: u8 = 0x20;

/// The option that carries the hardware address the target is at.
const TARGET_HARDWARE: u8 = 2;

/// The neighbour advertisement that says `address` is at `hardware`, to
/// nodes that did not ask: not an answer, not a router's, and overriding
/// what a node knows. Its checksum is left zero: the kernel fills it as it
/// sends through a socket of ICMPv6, over the addresses it sends between.
pub(crate) fn advertisement(address: Ipv6Addr, hardware: Hardware) -> [u8; ADVERTISEMENT] {
    let mut packet = [0; ADVERTISEMENT];
    packet[0] = v6::kind::NEIGHBOUR_ADVERTISEMENT;
    packet[4] = OVERRIDE;
    packet[8..24].copy_from_slice(&address.octets());
    packet[24] = TARGET_HARDWARE;
    // The option's length, in units of eight bytes.
    packet[25] = 1;
    packet[26..].copy_from_slice(&hardware);
    packet
}

/// Sends `packet`, an ICMPv6 message, out of the device the kernel numbers
/// `card` to every node of its link, from the card's own address on the
/// link and with the hop limit a neighbour takes an advertisement by, which
/// nothing that crossed a router has.
///
/// # Errors
///
/// When the socket cannot be made (it needs CAP_NET_RAW), and when the
/// device does not take the packet: one that is not there, is down, or has
/// no address on its link to send from.
pub(crate) fn send(card: u32, packet: &[u8]) -> io::Result<()> {
    // SAFETY: socket has no memory preconditions.
    let raw = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMPV6,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a socket just made and owned by nothing else.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    set(
        &socket,
        libc::IPV6_MULTICAST_HOPS,
        libc::c_int::from(v6::NEIGHBOURS_HOP_LIMIT),
    )?;
    // The host itself is one of the link's nodes, and has nothing to learn
    // of an address it answers for.
    set(&socket, libc::IPV6_MULTICAST_LOOP, 0)?;
    let to = libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: v6::ALL_NODES,
        },
        // The link the address is every node of: the kernel sends by this
        // device, and from its address on that link.
        sin6_scope_id: card,
    };
    // SAFETY: packet is the bytes of the length given and `to` a sockaddr_in6 of the size given, both living across the call.
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            0,
            (&raw const to).cast(),
            size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sets `option` of IPv6 on `socket` to `value`.
fn set(socket: &OwnedFd, option: libc::c_int, value: libc::c_int) -> io::Result<()> {
    // SAFETY: the option is a c_int of the size given, living across the call.
    let set = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_IPV6,
            option,
            (&raw const value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if set < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::netlink::{Change, Netlink};
    use crate::system;

    const CARD: Hardware = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];

    fn machine() -> Ipv6Addr {
        Ipv6Addr::from(v6::global(
            &[0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 2],
            [10, 64, 0, 2],
        ))
    }

    #[test]
    fn the_advertisement_says_unasked_that_the_address_is_at_the_card_and_overrides() {
        assert_eq!(
            advertisement(machine(), CARD),
            [
                136, 0, 0, 0, // a neighbour advertisement, its checksum the kernel's
                0x20, 0, 0, 0, // override alone: no router's, no answer
                0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x02, // the machine's address:
                0x00, 0x00, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x02, // the prefix, then its own
                2, 1, // the hardware address the target is at
                0x52, 0x54, 0x00, 0x12, 0x34, 0x56,
            ]
        );
    }

    /// Runs `test` on a thread in a network namespace of its own, which ends
    /// with the thread.
    fn in_a_namespace<T: Send>(test: impl FnOnce() -> T + Send) -> T {
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    // SAFETY: unshare touches no memory; CLONE_NEWNET moves only this thread to a network namespace of its own.
                    let unshared = unsafe { libc::unshare(libc::CLONE_NEWNET) };
                    assert_eq!(unshared, 0, "unshare: {}", io::Error::last_os_error());
                    test()
                })
                .join()
                .expect("the test's thread")
        })
    }

    /// A socket of ICMPv6 that hears what the device `index` receives, each
    /// wait for a packet bounded.
    pub(crate) fn hearing(index: u32) -> OwnedFd {
        // SAFETY: socket has no memory preconditions.
        let raw = unsafe {
            libc::socket(
                libc::AF_INET6,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::IPPROTO_ICMPV6,
            )
        };
        assert!(raw >= 0, "a socket: {}", io::Error::last_os_error());
        // SAFETY: raw is a socket just made and owned by nothing else.
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        let name = system::name(index).expect("the device's name");
        // SAFETY: the name is the bytes of the length given, living across the call.
        let bound = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                name.as_ptr().cast(),
                name.len() as libc::socklen_t,
            )
        };
        assert_eq!(bound, 0, "bound: {}", io::Error::last_os_error());
        // The hop limit each packet arrived with comes beside it.
        set(&socket, libc::IPV6_RECVHOPLIMIT, 1).expect("told the hop limit");
        let wait = libc::timeval {
            tv_sec: 0,
            tv_usec: 100_000,
        };
        // SAFETY: the option is a timeval of the size given, living across the call.
        let set = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const wait).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0, "a bounded wait: {}", io::Error::last_os_error());
        socket
    }

    /// The next packet `socket` hears within its wait: its bytes, the hop
    /// limit it arrived with, and the address it came from.
    pub(crate) fn heard(socket: &OwnedFd) -> Option<(Vec<u8>, libc::c_int, Ipv6Addr)> {
        let mut buffer = [0u8; 2048];
        let mut beside = [0u8; 64];
        let mut parts = libc::iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        };
        // SAFETY: a sockaddr_in6 is plain data, and all zero is one.
        let mut from: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        // SAFETY: a msghdr is plain data, and all zero is one that names nothing.
        let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
        message.msg_name = (&raw mut from).cast();
        message.msg_namelen = size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        message.msg_iov = &raw mut parts;
        message.msg_iovlen = 1;
        message.msg_control = beside.as_mut_ptr().cast();
        message.msg_controllen = beside.len();
        // SAFETY: the message names the address and the two buffers, each of the length given and living across the call.
        let length = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, 0) };
        let length = usize::try_from(length).ok()?;
        // SAFETY: the kernel filled the control buffer the message names, and CMSG_FIRSTHDR reads within its length.
        let first = unsafe { libc::CMSG_FIRSTHDR(&raw const message) };
        let mut hops = -1;
        if !first.is_null() {
            // SAFETY: first points at a header within the control buffer; a hop limit's data is a c_int behind it.
            unsafe {
                if (*first).cmsg_level == libc::IPPROTO_IPV6
                    && (*first).cmsg_type == libc::IPV6_HOPLIMIT
                {
                    hops = libc::CMSG_DATA(first)
                        .cast::<libc::c_int>()
                        .read_unaligned();
                }
            }
        }
        Some((
            buffer[..length].to_vec(),
            hops,
            Ipv6Addr::from(from.sin6_addr.s6_addr),
        ))
    }

    /// Whether the checksum `packet` carries holds for an ICMPv6 message
    /// sent from `from` to every node of the link: the sum over the two
    /// addresses, the length, the protocol and the message, checksum
    /// included, is all ones.
    fn checksum_holds(from: Ipv6Addr, packet: &[u8]) -> bool {
        let length = u32::try_from(packet.len()).expect("a length");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&from.octets());
        bytes.extend_from_slice(&v6::ALL_NODES);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, v6::ICMP6]);
        bytes.extend_from_slice(packet);
        let mut sum: u32 = bytes
            .chunks(2)
            .map(|pair| u32::from(pair[0]) << 8 | u32::from(pair.get(1).copied().unwrap_or(0)))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        sum == 0xffff
    }

    /// The advertisement leaves by the card and arrives at a neighbour on its
    /// link as one a neighbour takes: from the card's address on the link,
    /// with the hop limit nothing forwarded has, and a checksum that holds.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN and CAP_NET_RAW: ./check runs it with sudo"]
    fn an_advertisement_sent_out_of_the_card_arrives_at_a_neighbour_as_one_it_takes() {
        in_a_namespace(|| {
            let mut netlink = Netlink::open().expect("a netlink socket");
            netlink
                .make_pair("vx-ann", "vx-ann-n")
                .expect("a link with two ends");
            let card = system::index("vx-ann").expect("the card");
            let neighbour = system::index("vx-ann-n").expect("the neighbour");
            let hardware: Hardware = netlink
                .hardware(card)
                .expect("read")
                .expect("a hardware address")
                .try_into()
                .expect("six bytes");
            let packet = advertisement(machine(), hardware);

            netlink.set(card, Change::Up).expect("the card up");
            netlink
                .set(neighbour, Change::Up)
                .expect("the neighbour up");
            let hearing = hearing(neighbour);
            let started = Instant::now();
            let mut arrived = None;
            // The card's address on its link is the kernel's to make, and
            // takes a moment: until then nothing can be sent from it.
            while arrived.is_none() && started.elapsed() < Duration::from_secs(10) {
                let _ = send(card, &packet);
                while let Some((bytes, hops, from)) = heard(&hearing) {
                    if bytes.first() == Some(&v6::kind::NEIGHBOUR_ADVERTISEMENT)
                        && bytes.get(8..24) == Some(&machine().octets()[..])
                    {
                        arrived = Some((bytes, hops, from));
                        break;
                    }
                }
            }
            let (bytes, hops, from) = arrived.expect("the neighbour hears the advertisement");
            assert_eq!(hops, 255);
            assert_eq!(
                from.segments()[0],
                0xfe80,
                "from the card's address on the link"
            );
            assert_eq!(bytes.len(), ADVERTISEMENT);
            assert_eq!(bytes[..2], packet[..2]);
            assert_eq!(bytes[4..], packet[4..]);
            assert!(checksum_holds(from, &bytes), "{bytes:02x?} from {from}");

            netlink.remove(card).expect("the link removed");
            send(card, &packet).expect_err("no device, nothing sent");
        });
    }
}
