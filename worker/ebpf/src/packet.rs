use core::mem::size_of;

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::__sk_buff;
use aya_ebpf::programs::TcContext;
use virtax_network_maps::v6::Address6;
use virtax_network_maps::{Address, FlowKey, Hardware, protocol};

pub const IPV4: [u8; 2] = [0x08, 0x00];
pub const ARP: [u8; 2] = [0x08, 0x06];

pub const ETHERNET: usize = size_of::<Ethernet>();
/// Where what an IPv6 packet carries is taken to start: right after its
/// fixed header. No extension header is walked, so a packet with one is
/// judged as carrying that header and never as what lies behind it.
pub const CARRIED6: usize = ETHERNET + size_of::<Ipv6>();
const LONGEST_IPV4: usize = 60;
const HEADERS: usize = ETHERNET + LONGEST_IPV4 + size_of::<Tcp>();
const FRAGMENT_OFFSET: u16 = 0x1fff;

#[repr(C)]
pub struct Ethernet {
    pub destination: Hardware,
    pub source: Hardware,
    pub kind: [u8; 2],
}

#[repr(C)]
pub struct Ipv4 {
    pub version_length: u8,
    pub service: u8,
    pub length: [u8; 2],
    pub identification: [u8; 2],
    pub fragment: [u8; 2],
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: [u8; 2],
    pub source: Address,
    pub destination: Address,
}

#[repr(C)]
pub struct Ipv6 {
    /// The version, then the traffic class and the flow label.
    pub version: [u8; 4],
    pub length: [u8; 2],
    pub next: u8,
    pub hop_limit: u8,
    pub source: Address6,
    pub destination: Address6,
}

impl Ipv6 {
    /// How many bytes the packet says it carries after this header.
    pub fn carried(&self) -> usize {
        usize::from(u16::from_be_bytes(self.length))
    }
}

#[repr(C)]
pub struct Icmp6 {
    pub kind: u8,
    pub code: u8,
    pub checksum: [u8; 2],
}

/// A router solicitation before its options.
#[repr(C)]
pub struct RouterSolicitation {
    pub icmp: Icmp6,
    pub reserved: [u8; 4],
}

/// A neighbour solicitation before its options.
#[repr(C)]
pub struct NeighbourSolicitation {
    pub icmp: Icmp6,
    pub reserved: [u8; 4],
    pub target: Address6,
}

/// A neighbour advertisement before its options.
#[repr(C)]
pub struct NeighbourAdvertisement {
    pub icmp: Icmp6,
    /// Whether it is a router's, was asked for and overrides what was known,
    /// then nothing.
    pub flags: [u8; 4],
    pub target: Address6,
}

#[repr(C)]
pub struct Arp {
    pub hardware: [u8; 2],
    pub protocol: [u8; 2],
    pub hardware_length: u8,
    pub protocol_length: u8,
    pub operation: [u8; 2],
    pub sender_hardware: Hardware,
    pub sender: Address,
    pub target_hardware: Hardware,
    pub target: Address,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Ports {
    pub source: [u8; 2],
    pub destination: [u8; 2],
}

mod sealed {
    pub trait Header {}
}

impl sealed::Header for Ethernet {}
impl sealed::Header for Ipv4 {}
impl sealed::Header for Arp {}
impl sealed::Header for Ipv6 {}
impl sealed::Header for Icmp6 {}
impl sealed::Header for RouterSolicitation {}
impl sealed::Header for NeighbourSolicitation {}
impl sealed::Header for NeighbourAdvertisement {}
impl sealed::Header for Ports {}
impl sealed::Header for Tcp {}

#[repr(C)]
pub struct Tcp {
    pub ports: Ports,
    pub sequence: [u8; 4],
    pub acknowledged: [u8; 4],
    pub offset: u8,
    pub flags: u8,
}

pub mod tcp {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const ACK: u8 = 0x10;
}

#[derive(Clone, Copy)]
pub struct Frame {
    start: usize,
    end: usize,
}

impl Frame {
    pub fn headers(ctx: &TcContext) -> Option<Self> {
        if ctx.data() + HEADERS > ctx.data_end() {
            let wanted = ctx.len().min(HEADERS as u32);
            if wanted > 0 {
                ctx.pull_data(wanted).ok()?;
            }
        }
        Some(Self {
            start: ctx.data(),
            end: ctx.data_end(),
        })
    }

    pub fn ethernet(self) -> Option<&'static mut Ethernet> {
        self.header(0)
    }

    pub fn arp(self) -> Option<&'static mut Arp> {
        self.header(ETHERNET)
    }

    pub fn ipv4(self) -> Option<Packet> {
        let ip: &'static mut Ipv4 = self.header(ETHERNET)?;
        let length = usize::from(ip.version_length & 0x0f) * 4;
        if length < size_of::<Ipv4>() {
            return None;
        }
        Some(Packet {
            frame: self,
            ip,
            transport: ETHERNET + length,
        })
    }

    /// The IPv6 header of a frame that says it carries IPv6, when the header
    /// says so too.
    pub fn ipv6(self) -> Option<&'static mut Ipv6> {
        let ip: &'static mut Ipv6 = self.header(ETHERNET)?;
        (ip.version[0] >> 4 == 6).then_some(ip)
    }

    pub fn icmp6(self) -> Option<&'static mut Icmp6> {
        self.header(CARRIED6)
    }

    pub fn router_solicitation(self) -> Option<&'static mut RouterSolicitation> {
        self.header(CARRIED6)
    }

    pub fn neighbour_solicitation(self) -> Option<&'static mut NeighbourSolicitation> {
        self.header(CARRIED6)
    }

    pub fn neighbour_advertisement(self) -> Option<&'static mut NeighbourAdvertisement> {
        self.header(CARRIED6)
    }

    /// The ports of the TCP segment or UDP datagram an IPv6 packet carries
    /// right after its header, for a packet whose header says it carries
    /// one.
    pub fn ports6(self) -> Option<Ports> {
        self.header::<Ports>(CARRIED6).map(|ports| *ports)
    }

    fn header<T: sealed::Header>(self, offset: usize) -> Option<&'static mut T> {
        let at = self.start + offset;
        if at + size_of::<T>() > self.end {
            return None;
        }
        // SAFETY: the header lies wholly inside the packet's linear data, which stays valid and unmoved until the program returns or calls a helper that changes the packet; every Header is made of bytes, so any address is aligned for it.
        Some(unsafe { &mut *(at as *mut T) })
    }
}

#[derive(Clone, Copy)]
pub enum End {
    Source,
    Destination,
}

pub struct Packet {
    pub frame: Frame,
    pub ip: &'static mut Ipv4,
    transport: usize,
}

impl Packet {
    pub fn flow(&self, machine: End) -> Option<FlowKey> {
        let ports = self.ports()?;
        let (machine, machine_port, caller, caller_port) = match machine {
            End::Source => (
                self.ip.source,
                ports.source,
                self.ip.destination,
                ports.destination,
            ),
            End::Destination => (
                self.ip.destination,
                ports.destination,
                self.ip.source,
                ports.source,
            ),
        };
        Some(FlowKey {
            machine,
            caller,
            machine_port,
            caller_port,
            protocol: self.ip.protocol,
            _pad: [0; 3],
        })
    }

    /// Where the transport header starts in the frame.
    pub fn transport_at(&self) -> usize {
        self.transport
    }

    /// Whether it opens its flow: a connection's first segment, or any
    /// datagram, each of which is a call of its own.
    pub fn opens(&self) -> bool {
        self.ip.protocol != protocol::TCP || self.tcp_flags() & (tcp::SYN | tcp::ACK) == tcp::SYN
    }

    pub fn tcp_flags(&self) -> u8 {
        let first = u16::from_be_bytes(self.ip.fragment) & FRAGMENT_OFFSET == 0;
        if self.ip.protocol != protocol::TCP || !first {
            return 0;
        }
        self.frame
            .header::<Tcp>(self.transport)
            .map_or(0, |tcp| tcp.flags)
    }

    pub fn ports(&self) -> Option<Ports> {
        let carries = matches!(self.ip.protocol, protocol::TCP | protocol::UDP);
        let first = u16::from_be_bytes(self.ip.fragment) & FRAGMENT_OFFSET == 0;
        if carries && first {
            self.frame
                .header::<Ports>(self.transport)
                .map(|ports| *ports)
        } else {
            None
        }
    }
}

/// Whether the frame says it carries IPv6, read where it lies, with nothing
/// pulled and no map looked at: what the IPv6 programs ask first of every
/// frame, most of which are not theirs.
#[inline(always)]
pub fn is_ipv6(ctx: &TcContext) -> bool {
    let start = ctx.data();
    if start + ETHERNET > ctx.data_end() {
        return false;
    }
    // SAFETY: the fourteen bytes of the Ethernet header lie between the packet's start and its end, as just checked.
    let kind = unsafe { *((start + 12) as *const [u8; 2]) };
    same(&kind, &virtax_network_maps::v6::ETHERTYPE)
}

pub fn same<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut at = 0;
    while at < N {
        if a[at] != b[at] {
            return false;
        }
        at += 1;
    }
    true
}

pub struct Fields {
    pub ifindex: u32,
    pub traced: [u32; 5],
}

pub fn fields(ctx: &TcContext) -> Fields {
    let skb = ctx.as_ptr().cast::<__sk_buff>();
    // SAFETY: the context is the program's own skb; ifindex and cb are fields a classifier may read.
    unsafe {
        Fields {
            ifindex: (*skb).ifindex,
            traced: (*skb).cb,
        }
    }
}
