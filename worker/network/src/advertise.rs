//! The router advertisement said to a machine that did not ask for it.
//!
//! A machine that asks for a router is answered by the program at its tap.
//! What it learns of the answer runs out with the router's lifetime, and a
//! machine asks only as its link comes up: so the worker says the same
//! advertisement again before then, out of the machine's tap. The frame is
//! the answer's own, made of [`v6::router_advertisement`], and is sent to the
//! machine's hardware address, so that no other device hears it.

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
