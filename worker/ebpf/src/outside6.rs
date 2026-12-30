//! Whether the host would send what a machine sends over IPv6 out to the
//! outside.
//!
//! Over IPv4 the maps name the cluster's nodes and the host's own addresses,
//! and a machine is kept from each. Over IPv6 no map names them one by one,
//! so the rule here is one of shape: a machine's packet goes into the host
//! only when the host would send it out of the outside card through a
//! router. What the host would take for itself, send out another way, or
//! hand to a neighbour on the card's own link, where the cluster's nodes
//! are, never reaches the host at all. A node the router is the way to has
//! the shape of the outside: the worker names those by prefix, and the
//! program at the tap refuses them before it asks here.

use core::mem::size_of;

use aya_ebpf::EbpfContext;
use aya_ebpf::bindings::{
    BPF_FIB_LKUP_RET_FRAG_NEEDED, BPF_FIB_LKUP_RET_FWD_DISABLED, BPF_FIB_LKUP_RET_NO_NEIGH,
    BPF_FIB_LKUP_RET_NOT_FWDED, BPF_FIB_LKUP_RET_SUCCESS, bpf_fib_lookup,
};
use aya_ebpf::helpers::bpf_fib_lookup as fib_lookup;
use aya_ebpf::programs::TcContext;
use virtax_network_maps::v6::Address6;
use virtax_network_maps::{Config, Config6};

use crate::maps;
use crate::packet::{Ipv6, same};

const AF_INET6: u8 = 10;

/// Where the host would send a machine's packet, looked up as the host
/// routes what the machines send, from the device their traffic enters it
/// by.
pub enum Way {
    /// Out of the outside card to a router.
    Out,
    /// Not on at all: the destination is an address of the host's own or
    /// one it has no route for, or the host forwards nothing the machines
    /// send, and then the one cannot be told from the other.
    ThisHost,
    /// On, but not out of the outside card to a router: out of another
    /// device, to a neighbour on the card's own link, or by a route that
    /// refuses it.
    NotOut,
    /// The lookup could not be made.
    Unknown,
}

pub fn way(ctx: &TcContext, config: &Config, config6: &Config6, ip: &Ipv6) -> Way {
    let Some(params) = maps::fib() else {
        return Way::Unknown;
    };
    // SAFETY: the pointer is this CPU's slot of the lookup map, valid for the program's run and used by nothing else meanwhile; bpf_fib_lookup is plain integers, for which zero is a valid value, and an address is sixteen bytes wherever its four words lie.
    let found = unsafe {
        params.write_bytes(0, 1);
        (*params).family = AF_INET6;
        (*params).l4_protocol = ip.next;
        (*params).ifindex = config.device;
        (&raw mut (*params).__bindgen_anon_3.ipv6_src)
            .cast::<Address6>()
            .write(ip.source);
        (&raw mut (*params).__bindgen_anon_4.ipv6_dst)
            .cast::<Address6>()
            .write(ip.destination);
        fib_lookup(ctx.as_ptr(), params, size_of::<bpf_fib_lookup>() as i32, 0)
    };
    match u32::try_from(found) {
        Ok(BPF_FIB_LKUP_RET_NOT_FWDED | BPF_FIB_LKUP_RET_FWD_DISABLED) => Way::ThisHost,
        // A route was found, and the kernel wrote the way it takes before
        // it looked for the next hop's hardware address and judged the
        // frame's size against the card: the way is there whichever of the
        // three it answered.
        Ok(BPF_FIB_LKUP_RET_SUCCESS | BPF_FIB_LKUP_RET_NO_NEIGH | BPF_FIB_LKUP_RET_FRAG_NEEDED) => {
            // SAFETY: as above; the lookup wrote the device the packet leaves by, and the router's address over the destination when the route has a router. On a link of the host's own it has none, and the destination is left as it was.
            let (card, next_hop) = unsafe {
                (
                    (*params).ifindex,
                    &*(&raw const (*params).__bindgen_anon_4.ipv6_dst).cast::<Address6>(),
                )
            };
            if card == config6.outside && !same(next_hop, &ip.destination) {
                Way::Out
            } else {
                Way::NotOut
            }
        }
        Ok(_) => Way::NotOut,
        Err(_) => Way::Unknown,
    }
}
