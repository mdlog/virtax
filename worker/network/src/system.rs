use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use crate::{Error, TapName};

/// The name of the card `index`, while there is one.
pub(crate) fn name(index: u32) -> Option<String> {
    let mut buffer = [0u8; libc::IF_NAMESIZE];
    // SAFETY: the buffer is IF_NAMESIZE bytes, as if_indextoname writes at most.
    let named = unsafe { libc::if_indextoname(index, buffer.as_mut_ptr().cast()) };
    if named.is_null() {
        return None;
    }
    let end = buffer.iter().position(|byte| *byte == 0)?;
    String::from_utf8(buffer[..end].to_vec()).ok()
}

pub(crate) fn index(name: &str) -> Option<u32> {
    let name = CString::new(name).ok()?;
    // SAFETY: name is a NUL-terminated string that lives across the call.
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    (index != 0).then_some(index)
}

pub(crate) fn look_at_the_host() {
    let read = |path: &str| {
        std::fs::read_to_string(path)
            .ok()
            .map(|value| value.trim().to_owned())
    };
    if read("/proc/sys/net/ipv4/ip_forward").as_deref() != Some("1") {
        tracing::warn!("ip forwarding is off: machines cannot reach the outside through this host");
    }
    if strict(read("/proc/sys/net/ipv4/conf/all/rp_filter").as_deref()) {
        tracing::warn!(
            "net.ipv4.conf.all.rp_filter is 1 on this host: the kernel checks each packet's way back strictly on every device whatever the device's own setting, so machines reach no host service, nothing of this host and nothing outside. Set it to 0 or 2 (sysctl -w net.ipv4.conf.all.rp_filter=2, and the same in a file of /etc/sysctl.d so that it holds after a reboot); the worker does not change it"
        );
    }
}

/// Whether the host's check of a packet's way back for every device, as
/// read, is the strict one, which no device's own setting loosens: the
/// kernel takes the larger of the two.
pub(crate) fn strict(all: Option<&str>) -> bool {
    all == Some("1")
}

/// Turns the host's check of a packet's way back off for `device`, a tap or
/// the tunnel: a machine's packet comes in by its tap while the way back to
/// its address goes by the worker's own device, and the packet programs
/// check a machine's source themselves.
pub(crate) fn unchecked(device: &str) {
    let path = format!("/proc/sys/net/ipv4/conf/{device}/rp_filter");
    if let Err(error) = std::fs::write(&path, "0") {
        tracing::warn!(path, %error, "the host's check of a packet's way back stays on for this device");
    }
}

/// The host's setting `name` of IPv6 for `device`, as read: none where the
/// host has none.
fn setting6(device: &str, name: &str) -> Option<String> {
    std::fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{device}/{name}"))
        .ok()
        .map(|value| value.trim().to_owned())
}

/// A route to everywhere that the kernel itself took from a router's
/// advertisement, as its table of IPv6 routes marks it (RTF_DEFAULT,
/// RTF_ADDRCONF).
const FROM_AN_ADVERTISEMENT: u32 = 0x0001_0000 | 0x0004_0000;

/// The devices whose router this host would lose the moment IPv6 forwarding
/// goes on for any device: the kernel lets go every route to everywhere it
/// took from a router's advertisement itself, unless the route's device
/// takes advertisements while it forwards too (`accept_ra` 2). `routes` is
/// the kernel's table as /proc/net/ipv6_route gives it. A route a program
/// of the host's wrote from the advertisements it reads itself is not
/// marked so, and stays.
pub(crate) fn routers_lost_to_forwarding(
    routes: &str,
    accept_ra: impl Fn(&str) -> Option<String>,
) -> BTreeSet<String> {
    routes
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let length = fields.nth(1)?;
            let flags = u32::from_str_radix(fields.nth(6)?, 16).ok()?;
            let device = fields.next()?;
            (length == "00"
                && flags & FROM_AN_ADVERTISEMENT != 0
                && accept_ra(device).as_deref() != Some("2"))
            .then(|| device.to_owned())
        })
        .collect()
}

/// Has the worker's own `device`, and the `card` IPv6 leaves by, pass IPv6
/// on between the machines and the outside as far as that is the worker's
/// to set, and says what of the host's own settings stands in the way:
/// those it does not change.
///
/// `force_forwarding`, where the kernel has it (6.17 on), has one device
/// pass on whatever the host's setting for all of them, and changes nothing
/// else. `forwarding` for the worker's device is what the programs' look at
/// the host's routes asks for; for the card it is set only where the card
/// `answers` its neighbours for the machines, which the kernel does for a
/// device that forwards alone. A write of either `forwarding` has the
/// kernel let go the router it heard of by itself, and a card that forwards
/// hears no more of it, unless `accept_ra` is 2 there: on such a host
/// neither is written.
///
/// A card that answers is the worker's to set for it. Its `accept_ra` is
/// made 2 where it is 1, before it is had to forward: it hears its router
/// as it did. It is had to answer for the addresses the worker names to it
/// (`proxy_ndp`), and at once (`proxy_delay` 0). A neighbour that knows a
/// machine's address asks the address itself whether it is still there,
/// and that question the kernel takes as a packet to pass on to the
/// machine: it answers in the machine's place only where the host's
/// `proxy_ndp` for all devices says so, which is set as well. Without it
/// such a neighbour gives the machine up every few seconds and asks the
/// whole link again, and a flow stalls as long.
pub(crate) fn pass_ipv6_on(device: &str, card: Option<&str>, answers: bool) {
    for name in ["all", device].into_iter().chain(card) {
        if setting6(name, "disable_ipv6").as_deref() != Some("0") {
            tracing::warn!(
                setting = format!("net.ipv6.conf.{name}.disable_ipv6"),
                "IPv6 is off on this host where the machines' IPv6 goes by: machines reach neither this host nor the outside over IPv6; the worker does not change it"
            );
        }
    }
    let all = setting6("all", "forwarding").as_deref() == Some("1");
    for name in std::iter::once(device).chain(card) {
        if !set6(name, "force_forwarding") && !all {
            tracing::warn!(
                device = name,
                "IPv6 forwarding is off on this host (net.ipv6.conf.all.forwarding is 0), and its kernel cannot have one device alone pass on (no force_forwarding before 6.17): machines reach nothing outside over IPv6; the worker does not change it"
            );
        }
    }
    if let Some(card) = card.filter(|_| answers)
        && setting6(card, "accept_ra").as_deref() == Some("1")
        && std::fs::write(format!("/proc/sys/net/ipv6/conf/{card}/accept_ra"), "2").is_ok()
    {
        tracing::info!(
            card,
            "the card goes on taking its router's advertisements while it forwards (net.ipv6.conf.CARD.accept_ra is 2 now, and was 1)"
        );
    }
    let routes = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let lost = routers_lost_to_forwarding(&routes, |device| setting6(device, "accept_ra"));
    for name in std::iter::once(device).chain(card.filter(|_| answers)) {
        if setting6(name, "forwarding").as_deref() == Some("1") {
            continue;
        }
        if !lost.is_empty() {
            tracing::warn!(
                device = name,
                routers = ?lost,
                "this host has its IPv6 router from the router's own advertisements, and its kernel lets such a router go the moment forwarding goes on for any device: forwarding stays off for this device, and machines reach nothing outside over IPv6. Set net.ipv6.conf.DEVICE.accept_ra to 2 for the devices named and start the worker again; the worker does not change it"
            );
            continue;
        }
        if Some(name) == card && setting6(name, "accept_ra").as_deref() == Some("1") {
            tracing::warn!(
                card = name,
                "the card takes a router's advertisements only while it does not forward (its accept_ra is 1, and cannot be made 2): forwarding stays off for it, and it answers no neighbour for the machines"
            );
            continue;
        }
        if !set6(name, "forwarding") {
            tracing::warn!(
                device = name,
                "IPv6 forwarding stays off for this device: machines reach nothing outside over IPv6"
            );
        }
    }
    if let Some(card) = card.filter(|_| answers) {
        if !set6(card, "proxy_ndp") {
            tracing::warn!(
                card,
                "the card cannot be had to answer its link's neighbours for the machines (net.ipv6.conf.CARD.proxy_ndp): nothing on the card's link reaches a machine over IPv6"
            );
        }
        if !set6("all", "proxy_ndp") {
            tracing::warn!(
                "the host cannot be had to answer a neighbour that asks a machine's address itself whether it is still there (net.ipv6.conf.all.proxy_ndp): such a neighbour gives the machine up every few seconds and asks the whole link again, and a flow stalls as long"
            );
        }
        // The kernel waits up to this long before it answers for another,
        // and a neighbour's first packets to a machine wait with it.
        let delay = format!("/proc/sys/net/ipv6/neigh/{card}/proxy_delay");
        let waits = std::fs::read_to_string(&delay).map_or(true, |delay| delay.trim() != "0");
        if waits && std::fs::write(&delay, "0").is_err() {
            tracing::warn!(
                card,
                "the card answers its link's neighbours for the machines only after a wait (net.ipv6.neigh.CARD.proxy_delay cannot be set to 0): the first packets to a machine wait as long"
            );
        }
    }
}

/// Whether the host chooses what it sends out by the device numbered
/// `index` from among that device's own addresses alone
/// (`use_oif_addrs_only`), and so never from an address of another device.
pub(crate) fn chooses_among_its_own(index: u32) -> bool {
    name(index)
        .is_some_and(|device| setting6(&device, "use_oif_addrs_only").as_deref() == Some("1"))
}

/// Sets the host's setting `name` of IPv6 for `device` to 1 where it is not
/// 1 already, and says whether it is 1 now: a setting the kernel does not
/// have is not.
fn set6(device: &str, name: &str) -> bool {
    setting6(device, name).as_deref() == Some("1")
        || std::fs::write(format!("/proc/sys/net/ipv6/conf/{device}/{name}"), "1").is_ok()
}

pub(crate) fn look_at_the_tunnel(device: &str) {
    let path = format!("/proc/sys/net/ipv4/conf/{device}/forwarding");
    let forwards = std::fs::read_to_string(&path).is_ok_and(|value| value.trim() == "1");
    if !forwards {
        tracing::warn!(
            path,
            "forwarding is off on the tunnel: what machines send back cannot go out of the edge"
        );
    }
}

pub(crate) fn make_tap(name: &TapName) -> Result<(), Error> {
    let tun = queue(name)?;
    // SAFETY: TUNSETPERSIST takes an integer argument and touches no memory of ours.
    let persist = unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETPERSIST, 1 as libc::c_ulong) };
    if persist < 0 {
        return Err(Error::Tap {
            action: "keeping",
            tap: name.clone(),
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

pub(crate) fn queue(name: &TapName) -> Result<File, Error> {
    let failed = |action| {
        move |source| Error::Tap {
            action,
            tap: name.clone(),
            source,
        }
    };
    let tun = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(failed("opening /dev/net/tun for"))?;
    // SAFETY: ifreq is plain data for which all zeroes is a valid value.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.as_str().bytes()) {
        *slot = libc::c_char::from_ne_bytes([byte]);
    }
    let flags = libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR | libc::IFF_MULTI_QUEUE;
    request.ifr_ifru.ifru_flags = i16::try_from(flags)
        .map_err(|_| failed("making")(io::Error::from(io::ErrorKind::InvalidInput)))?;
    // SAFETY: TUNSETIFF reads and writes the ifreq it is given, which lives across the call.
    let set = unsafe { libc::ioctl(tun.as_raw_fd(), libc::TUNSETIFF, &raw mut request) };
    if set < 0 {
        return Err(failed("making")(io::Error::last_os_error()));
    }
    Ok(tun)
}

pub(crate) fn monotonic() -> Duration {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one timespec, which lives across the call.
    let read = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut now) };
    if read != 0 {
        return Duration::ZERO;
    }
    Duration::new(
        u64::try_from(now.tv_sec).unwrap_or(0),
        u32::try_from(now.tv_nsec).unwrap_or(0),
    )
}

pub(crate) fn is_bpf(path: &std::path::Path) -> Result<bool, Error> {
    let failed = |source| Error::File {
        action: "reading the file system of",
        path: path.to_owned(),
        source,
    };
    let name = CString::new(path.as_os_str().as_encoded_bytes())
        .map_err(|_| failed(io::Error::from(io::ErrorKind::InvalidInput)))?;
    // SAFETY: statfs is plain data for which all zeroes is a valid value.
    let mut found: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: name is NUL-terminated and found is one statfs; both live across the call.
    let read = unsafe { libc::statfs(name.as_ptr(), &raw mut found) };
    if read != 0 {
        return Err(failed(io::Error::last_os_error()));
    }
    Ok(found.f_type == libc::BPF_FS_MAGIC)
}

// BPF_OBJ_GET and BPF_LINK_DETACH in the bpf command enum of linux/bpf.h.
const OBJECT_GET: libc::c_long = 7;
const LINK_DETACH: libc::c_long = 34;

#[repr(C)]
struct ObjectGet {
    pathname: u64,
    bpf_fd: u32,
    file_flags: u32,
}

#[repr(C)]
struct LinkDetach {
    link_fd: u32,
}

fn bpf<T>(command: libc::c_long, attributes: &mut T) -> io::Result<libc::c_long> {
    let size = libc::c_uint::try_from(std::mem::size_of::<T>())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: attributes is one repr(C) value of the layout the command reads, living across the call.
    let answer =
        unsafe { libc::syscall(libc::SYS_bpf, command, std::ptr::from_mut(attributes), size) };
    if answer < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(answer)
}

pub(crate) fn detach(pin: &Path) -> Result<(), Error> {
    let failed = |action| {
        move |source| Error::File {
            action,
            path: pin.to_owned(),
            source,
        }
    };
    let name = CString::new(pin.as_os_str().as_encoded_bytes())
        .map_err(|_| failed("opening")(io::Error::from(io::ErrorKind::InvalidInput)))?;
    let mut get = ObjectGet {
        pathname: u64::try_from(name.as_ptr().addr())
            .map_err(|_| failed("opening")(io::Error::from(io::ErrorKind::InvalidInput)))?,
        bpf_fd: 0,
        file_flags: 0,
    };
    let fd = match bpf(OBJECT_GET, &mut get) {
        Ok(fd) => fd,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(failed("opening")(error)),
    };
    let fd = i32::try_from(fd)
        .map_err(|_| failed("opening")(io::Error::from(io::ErrorKind::InvalidData)))?;
    // SAFETY: BPF_OBJ_GET returned a new descriptor that nothing else owns.
    let link = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut detach = LinkDetach {
        link_fd: link.as_raw_fd().cast_unsigned(),
    };
    match bpf(LINK_DETACH, &mut detach) {
        Ok(_) => {}
        Err(error) if error.raw_os_error() == Some(libc::ENOLINK) => {}
        Err(error) => return Err(failed("detaching the link at")(error)),
    }
    std::fs::remove_file(pin).map_err(failed("removing"))
}
