//! The router advertisement said to a machine that did not ask for it, and
//! the question put to a machine that never asked this worker for a router.
//!
//! A machine that asks for a router is answered by the program at its tap.
//! What it learns of the answer runs out with the router's lifetime, and a
//! machine asks only as its link comes up: so the worker says the same
//! advertisement again before then, out of the machine's tap. The frame is
//! the answer's own, made of [`v6::router_advertisement`], and is sent to the
//! machine's hardware address, so that no other device hears it.
//!
//! Which machines to say it to is noted by the program where a machine asks,
//! on the worker it asks at. A machine that wakes or moves onto another
//! worker asks nothing there, its link never having gone down, so that
//! worker would never say the advertisement to it, and the machine would
//! lose its router when the lifetime ran out. Such a machine is asked
//! instead ([`question`]) whether it holds the address the worker expects of
//! it. A guest that speaks IPv6 answers, the program at its tap notes the
//! answer as it notes one that asks for a router, and the advertisement
//! follows. A guest that does not speak IPv6 says nothing, and is left on
//! IPv4.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use virtax_network_maps::{Address, Hardware, hardware, v6};

/// An Ethernet header: the two hardware addresses, then the EtherType.
const ETHERNET: usize = 14;

/// A router advertisement as a machine's device receives it, whole.
pub const FRAME: usize = ETHERNET + v6::ROUTER_ADVERTISEMENT;

/// The frame that says `advertisement` to the device whose hardware address
/// is `to`, from the gateway `gateway`: the advertisement is addressed to
/// every node of the link, and its frame to the one device (RFC 6085), from
/// the hardware address the advertisement itself names as the router's.
#[must_use]
pub fn frame(
    to: Hardware,
    gateway: Address,
    advertisement: &[u8; v6::ROUTER_ADVERTISEMENT],
) -> [u8; FRAME] {
    let mut frame = [0; FRAME];
    let (header, packet) = frame.split_at_mut(ETHERNET);
    header[..6].copy_from_slice(&to);
    header[6..12].copy_from_slice(&hardware(gateway));
    header[12..].copy_from_slice(&v6::ETHERTYPE);
    packet.copy_from_slice(advertisement);
    frame
}

/// The question as a machine's device receives it, whole.
pub const QUESTION: usize = ETHERNET + v6::NEIGHBOUR_SOLICITATION;

/// The frame that asks the machine at `machine` whether it holds the address
/// it makes on its link of its own hardware address
/// ([`v6::link_local`]): a neighbour solicitation from the gateway
/// `gateway`, to that address itself and to the machine's hardware address
/// alone, as a neighbour asks an address it already knows. No other device
/// hears it, and a machine that holds the address answers the gateway.
#[must_use]
pub fn question(gateway: Address, machine: Address) -> [u8; QUESTION] {
    let mut frame = [0; QUESTION];
    let (header, packet) = frame.split_at_mut(ETHERNET);
    header[..6].copy_from_slice(&hardware(machine));
    header[6..12].copy_from_slice(&hardware(gateway));
    header[12..].copy_from_slice(&v6::ETHERTYPE);
    packet.copy_from_slice(&v6::neighbour_solicitation(
        &v6::link_local(machine),
        &v6::link_local(gateway),
        hardware(gateway),
    ));
    frame
}

/// Sends `frame`, an Ethernet frame whole, out of the tap the kernel numbers
/// `tap`, toward its machine: through a packet socket bound to the tap, which
/// gives the device the frame as it is. The socket is of no protocol, so
/// nothing the machine sends meanwhile is copied to it, and it is closed
/// once the frame is sent.
///
/// # Errors
///
/// When the socket cannot be made (it needs CAP_NET_RAW), when there is no
/// device `tap`, and when the device does not take the frame: one that is
/// down, as the tap of a machine that does not run, takes none. A frame the
/// kernel took and then dropped is no error: a device that has only just
/// come up is given its queue a moment later, and what is sent to it
/// meanwhile is lost.
pub fn send(tap: u32, frame: &[u8]) -> io::Result<()> {
    let index =
        libc::c_int::try_from(tap).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: socket has no memory preconditions.
    let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is a socket just made and owned by nothing else.
    let socket = unsafe { OwnedFd::from_raw_fd(raw) };
    let address = device(index, 0);
    // SAFETY: the address is a sockaddr_ll of the size given, living across the call.
    let bound = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if bound < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: frame is the bytes of the length given, living across the call.
    let sent = unsafe { libc::send(socket.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The device `index` as a packet socket is bound to it, for the frames of
/// `protocol` (an EtherType, in network order): of none, when zero.
fn device(index: libc::c_int, protocol: u16) -> libc::sockaddr_ll {
    libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as libc::c_ushort,
        sll_protocol: protocol,
        sll_ifindex: index,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::netlink::{Change, Netlink};
    use crate::system;

    const PREFIX: v6::Prefix = [0xfd, 0x5a, 0x17, 0x2b, 0x00, 0x01, 0x00, 0x00];
    const GATEWAY: Address = [10, 64, 0, 1];
    const MACHINE: Address = [10, 64, 0, 2];

    fn advertisement() -> [u8; v6::ROUTER_ADVERTISEMENT] {
        v6::router_advertisement(&PREFIX, GATEWAY, 1450)
    }

    #[test]
    fn the_frame_is_the_advertisement_behind_an_ethernet_header_to_the_machine_alone() {
        let advertisement = advertisement();
        let frame = frame(hardware(MACHINE), GATEWAY, &advertisement);
        assert_eq!(frame.len(), 118);
        assert_eq!(
            frame[..ETHERNET],
            [
                0x02, 0x00, 0x0a, 0x40, 0x00,
                0x02, // to the machine's device, not to every node
                0x02, 0x00, 0x0a, 0x40, 0x00, 0x01, // from the gateway
                0x86, 0xdd, // IPv6
            ]
        );
        assert_eq!(frame[ETHERNET..], advertisement);
    }

    /// What a guest checks of an advertisement before it takes it, at the
    /// offsets it reads them at in the frame.
    #[test]
    fn the_frame_carries_what_a_guest_takes_an_advertisement_by() {
        let frame = frame(hardware(MACHINE), GATEWAY, &advertisement());
        assert_eq!(frame[14..22], [0x60, 0, 0, 0, 0, 64, 58, 255]);
        assert_eq!(
            frame[22..38],
            v6::link_local(GATEWAY),
            "from a link-local address"
        );
        assert_eq!(frame[38..54], v6::ALL_NODES);
        assert_eq!(frame[54], v6::kind::ROUTER_ADVERTISEMENT);
        assert_eq!(
            frame[70..78],
            [1, 1, 0x02, 0x00, 0x0a, 0x40, 0x00, 0x01],
            "the router's hardware address"
        );
        assert_eq!(
            frame[72..78],
            frame[6..12],
            "which is the one the frame comes from"
        );
        assert_eq!(frame[102..110], PREFIX);
    }

    #[test]
    fn the_question_asks_the_machines_own_address_of_the_machine_alone() {
        #[rustfmt::skip]
        let wanted: [u8; QUESTION] = [
            // to the machine's device, not to every node; from the gateway; IPv6
            0x02, 0x00, 0x0a, 0x40, 0x00, 0x02,
            0x02, 0x00, 0x0a, 0x40, 0x00, 0x01,
            0x86, 0xdd,
            // 32 bytes of ICMPv6, with the hop limit nothing forwarded has,
            // fe80::aff:fe40:1 → fe80::aff:fe40:2
            0x60, 0, 0, 0, 0, 32, 58, 255,
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x01,
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x02,
            // a neighbour solicitation, its checksum worked out by hand
            135, 0, 0x54, 0x1b, 0, 0, 0, 0,
            // who has fe80::aff:fe40:2
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a, 0xff, 0xfe, 0x40, 0x00, 0x02,
            // the asker's hardware address, which is the one the frame comes from
            1, 1, 0x02, 0x00, 0x0a, 0x40, 0x00, 0x01,
        ];
        assert_eq!(question(GATEWAY, MACHINE), wanted);
        assert_eq!(QUESTION, 86);
        assert_eq!(left_over(&wanted[ETHERNET..]), 0);
    }

    #[test]
    fn the_question_to_another_machine_is_for_its_address_and_to_it_alone() {
        let other = question(GATEWAY, [10, 64, 9, 200]);
        assert_eq!(other[..6], [0x02, 0x00, 0x0a, 0x40, 0x09, 0xc8]);
        assert_eq!(other[38..54], v6::link_local([10, 64, 9, 200]));
        assert_eq!(other[62..78], v6::link_local([10, 64, 9, 200]));
        assert_eq!(other[56..58], [0x40, 0x8f], "worked out by hand as well");
        assert_eq!(left_over(&other[ETHERNET..]), 0);
        assert_eq!(other[6..38], question(GATEWAY, MACHINE)[6..38]);
    }

    /// What is left of the sum RFC 4443 has a receiver make over an ICMPv6
    /// message, the addresses it went between, its length and ICMPv6's
    /// number: zero where the checksum the message carries is right.
    fn left_over(packet: &[u8]) -> u16 {
        let message = &packet[v6::IPV6_HEADER..];
        let length = u32::try_from(message.len()).expect("a length");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&packet[8..40]);
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, v6::ICMP6]);
        bytes.extend_from_slice(message);
        let mut sum: u32 = bytes
            .chunks(2)
            .map(|pair| u32::from(pair[0]) << 8 | u32::from(pair.get(1).copied().unwrap_or(0)))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !u16::try_from(sum).expect("folded")
    }

    #[test]
    fn the_frame_differs_for_another_machine_only_in_whom_it_is_to() {
        let advertisement = advertisement();
        let one = frame(hardware(MACHINE), GATEWAY, &advertisement);
        let other = frame(hardware([10, 64, 9, 200]), GATEWAY, &advertisement);
        assert_eq!(other[..6], [0x02, 0x00, 0x0a, 0x40, 0x09, 0xc8]);
        assert_eq!(one[6..], other[6..]);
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

    /// A packet socket that hears every frame the device `index` receives,
    /// each wait for one bounded.
    fn hearing(index: u32) -> OwnedFd {
        // SAFETY: socket has no memory preconditions.
        let raw = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        assert!(raw >= 0, "a packet socket: {}", io::Error::last_os_error());
        // SAFETY: raw is a socket just made and owned by nothing else.
        let socket = unsafe { OwnedFd::from_raw_fd(raw) };
        let every = u16::try_from(libc::ETH_P_ALL)
            .expect("an EtherType")
            .to_be();
        let address = device(i32::try_from(index).expect("an index"), every);
        // SAFETY: the address is a sockaddr_ll of the size given, living across the call.
        let bound = unsafe {
            libc::bind(
                socket.as_raw_fd(),
                (&raw const address).cast(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        assert_eq!(bound, 0, "bound: {}", io::Error::last_os_error());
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

    /// Whether `frame`, sent out of `tap`, arrives at `socket` within a few
    /// seconds, among whatever else the device hears (what the kernel itself
    /// sends as a link comes up). It is sent again each time a wait runs out:
    /// a device that has only just come up is given its queue a moment
    /// later, and until then the kernel takes a frame for it and drops it.
    fn arrives(tap: u32, socket: &OwnedFd, frame: &[u8]) -> bool {
        let started = Instant::now();
        let mut buffer = [0u8; 2048];
        send(tap, frame).expect("sent out of the worker's end");
        while started.elapsed() < Duration::from_secs(5) {
            // SAFETY: the buffer is the bytes of the length given, living across the call.
            let length = unsafe {
                libc::recv(
                    socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            match usize::try_from(length) {
                Ok(length) if buffer.get(..length) == Some(frame) => return true,
                Ok(_) => {}
                Err(_) => send(tap, frame).expect("sent again"),
            }
        }
        false
    }

    /// The first neighbour advertisement `socket` hears `within` of
    /// `question` being sent out of `tap`, from the device the question is
    /// to, whole. The question is sent again each time a wait runs out, as
    /// in [`arrives`].
    fn answer(tap: u32, socket: &OwnedFd, question: &[u8], within: Duration) -> Option<Vec<u8>> {
        let started = Instant::now();
        let mut buffer = [0u8; 2048];
        send(tap, question).expect("asked out of the worker's end");
        while started.elapsed() < within {
            // SAFETY: the buffer is the bytes of the length given, living across the call.
            let length = unsafe {
                libc::recv(
                    socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    0,
                )
            };
            match usize::try_from(length) {
                Ok(length) => {
                    let frame = &buffer[..length];
                    if frame.get(6..12) == question.get(..6)
                        && frame.get(12..14) == Some(&v6::ETHERTYPE[..])
                        && frame.get(20) == Some(&v6::ICMP6)
                        && frame.get(54) == Some(&v6::kind::NEIGHBOUR_ADVERTISEMENT)
                    {
                        return Some(frame.to_vec());
                    }
                }
                Err(_) => send(tap, question).expect("asked again"),
            }
        }
        None
    }

    /// A guest's kernel that holds the address the worker expects of its
    /// machine answers the question, to the gateway and at once: with an
    /// advertisement from that address and for it, which is what the
    /// program at the machine's tap notes the machine by.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN and CAP_NET_RAW: ./check runs it with sudo"]
    fn a_kernel_that_holds_the_machines_address_answers_the_question_from_it_and_for_it() {
        in_a_namespace(|| {
            let mut netlink = Netlink::open().expect("a netlink socket");
            netlink
                .make_pair("vx-ask", "vx-ask-m")
                .expect("a cable with two ends");
            let tap = system::index("vx-ask").expect("the worker's end");
            let machine = system::index("vx-ask-m").expect("the machine's end");
            // The machine's end is a guest's device: it has the hardware
            // address the worker gives a machine, and makes its address on
            // the link of it, which it holds at once.
            netlink
                .set(machine, Change::Hardware(hardware(MACHINE)))
                .expect("the machine's hardware address");
            for (setting, value) in [("addr_gen_mode", "0"), ("accept_dad", "0")] {
                std::fs::write(format!("/proc/sys/net/ipv6/conf/vx-ask-m/{setting}"), value)
                    .expect("the machine's end set as a guest's");
            }
            netlink.set(tap, Change::Up).expect("the worker's end up");
            netlink
                .set(machine, Change::Up)
                .expect("the machine's end up");
            let hearing = hearing(tap);

            let asked = question(GATEWAY, MACHINE);
            let answer = answer(tap, &hearing, &asked, Duration::from_secs(5))
                .expect("the machine's kernel answers");
            assert_eq!(answer[..6], hardware(GATEWAY), "to the gateway alone");
            assert_eq!(answer[6..12], hardware(MACHINE));
            assert_eq!(answer[21], v6::NEIGHBOURS_HOP_LIMIT);
            assert_eq!(
                answer[22..38],
                v6::link_local(MACHINE),
                "from the address asked"
            );
            assert_eq!(answer[38..54], v6::link_local(GATEWAY));
            assert_eq!(answer[58] & 0x40, 0x40, "an answer to a question");
            assert_eq!(
                answer[62..78],
                v6::link_local(MACHINE),
                "for the address asked"
            );
            assert_eq!(left_over(&answer[ETHERNET..]), 0);
            // Asked at the address itself, and not as one of every node
            // that might hold it, a Linux guest names no hardware address
            // in its answer and overrides nothing: the program that notes
            // the answer can ask for neither.
            assert_eq!(
                answer.len(),
                ETHERNET + v6::IPV6_HEADER + 24,
                "{answer:02x?}"
            );
            assert_eq!(answer[58] & 0x20, 0, "no override");

            // Another machine's address is not this one's to answer for,
            // though the question comes to its device.
            let mut other = question(GATEWAY, [10, 64, 0, 3]);
            other[..6].copy_from_slice(&hardware(MACHINE));
            assert_eq!(
                self::answer(tap, &hearing, &other, Duration::from_secs(1)),
                None
            );
        });
    }

    /// The frame leaves by the device it is sent out of and arrives whole at
    /// the other end of its cable, as a machine's device receives what leaves
    /// by its tap; a device that is down or not there takes none, and says so.
    #[test]
    #[ignore = "needs CAP_NET_ADMIN and CAP_NET_RAW: ./check runs it with sudo"]
    fn a_frame_sent_out_of_one_end_of_a_cable_arrives_whole_at_the_other() {
        in_a_namespace(|| {
            let mut netlink = Netlink::open().expect("a netlink socket");
            netlink
                .make_pair("vx-adv", "vx-adv-m")
                .expect("a cable with two ends");
            let tap = system::index("vx-adv").expect("the worker's end");
            let machine = system::index("vx-adv-m").expect("the machine's end");
            let frame = frame(hardware(MACHINE), GATEWAY, &advertisement());

            let down = send(tap, &frame).expect_err("a device that is down takes no frame");
            assert_eq!(down.raw_os_error(), Some(libc::ENETDOWN));

            netlink.set(tap, Change::Up).expect("the worker's end up");
            netlink
                .set(machine, Change::Up)
                .expect("the machine's end up");
            let hearing = hearing(machine);
            assert!(
                arrives(tap, &hearing, &frame),
                "the machine's end hears the frame, byte for byte"
            );

            netlink.remove(tap).expect("the cable removed");
            let gone = send(tap, &frame).expect_err("no device, no frame");
            assert_eq!(gone.raw_os_error(), Some(libc::ENODEV));
        });
    }
}
