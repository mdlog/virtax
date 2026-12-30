//! What a machine asks its link over IPv6, answered at its tap as ARP is.
//!
//! The gateway is the one neighbour a machine has: it is the router a
//! machine hears of, and it stands for every address a machine asks the
//! hardware address of. Nothing a machine says of neighbours is carried on to
//! anyone, so no machine speaks as a router or as another machine. All the
//! worker takes from it is which machines to go on advertising to.

use core::mem::size_of;

use aya_ebpf::programs::TcContext;
use virtax_network_maps::v6;
use virtax_network_maps::{Address, Config, Config6, hardware};

use crate::decision::{Decision, Reason};
use crate::maps;
use crate::packet::{
    ETHERNET, Frame, NeighbourAdvertisement, NeighbourSolicitation, RouterSolicitation, same,
};

/// Answers a machine that asks whose hardware address `target` has: the
/// gateway's, when the target is the gateway's own link-local address or an
/// address under the cluster's prefix other than the machine's. One sent from
/// the unspecified address is a machine trying an address before it takes
/// it, and is never answered: an answer would tell it the address is taken.
/// So a guest that makes an address the worker does not expect keeps it, and
/// is only never let through with it.
// Inlined into the program that answers, as ARP's answer is: called, its frame on top of the program's goes over the verifier's 512 bytes.
#[inline(always)]
pub fn solicited(
    ctx: &TcContext,
    frame: Frame,
    config: &Config,
    config6: &Config6,
    own: Address,
    ifindex: u32,
) -> Decision {
    let (Some(ip), Some(solicitation)) = (frame.ipv6(), frame.neighbour_solicitation()) else {
        return Decision::Drop(Reason::Short);
    };
    if ip.carried() < size_of::<NeighbourSolicitation>() {
        return Decision::Drop(Reason::Short);
    }
    if ip.hop_limit != v6::NEIGHBOURS_HOP_LIMIT || solicitation.icmp.code != 0 {
        return Decision::Drop(Reason::Neighbours);
    }
    // The two addresses are read where they lie in the frame, and the answer
    // is made of them before the frame is: sixteen bytes held by value are
    // sixteen registers the verifier's stack has no room to keep.
    let asker = &ip.source;
    if same(asker, &v6::UNSPECIFIED) {
        return Decision::Drop(Reason::Neighbours);
    }
    let global = v6::global(&config6.prefix, own);
    if !same(asker, &v6::link_local(own)) && !same(asker, &global) {
        return Decision::Drop(Reason::Spoofed);
    }
    let asked = &solicitation.target;
    let the_gateways = same(asked, &v6::link_local(config.gateway));
    let another_machines = v6::within(&config6.prefix, asked) && !same(asked, &global);
    if !the_gateways && !another_machines {
        return Decision::Drop(Reason::Neighbours);
    }
    let advertisement = v6::neighbour_advertisement(asked, hardware(config.gateway), asker);
    answer(ctx, config, own, ifindex, &advertisement)
}

/// Answers a machine that asks for a router with the cluster's
/// advertisement, and notes that it asked. Only a machine that asks from the
/// link-local address the worker expects of it is answered: a guest that
/// makes another never hears of a router, makes no address under the prefix
/// and stays on IPv4, rather than make one the programs would drop.
// Inlined, as `solicited` is.
#[inline(always)]
pub fn asked(
    ctx: &TcContext,
    frame: Frame,
    config: &Config,
    config6: &Config6,
    own: Address,
    ifindex: u32,
) -> Decision {
    let (Some(ip), Some(solicitation)) = (frame.ipv6(), frame.router_solicitation()) else {
        return Decision::Drop(Reason::Short);
    };
    if ip.carried() < size_of::<RouterSolicitation>() {
        return Decision::Drop(Reason::Short);
    }
    if ip.hop_limit != v6::NEIGHBOURS_HOP_LIMIT || solicitation.icmp.code != 0 {
        return Decision::Drop(Reason::Neighbours);
    }
    if same(&ip.source, &v6::UNSPECIFIED) {
        return Decision::Drop(Reason::Neighbours);
    }
    if !same(&ip.source, &v6::link_local(own)) {
        return Decision::Drop(Reason::Spoofed);
    }
    maps::asked6(own);
    answer(ctx, config, own, ifindex, &config6.advertisement)
}

/// Notes a machine that answers the worker's own question, and drops the
/// answer as everything a machine says of neighbours, which is carried on to
/// nobody. A machine woken or moved onto this worker has its router already
/// and asks for none, so it would never be noted here, hear no advertisement
/// again, and lose its route when the last one it heard ran out. The worker
/// therefore asks each machine it has not noted whose its link-local address
/// is, from the gateway's, and the machine's answer to the gateway for that
/// address, from that address, is taken as its asking was. The answer need
/// say no more than the address: asked alone, a machine leaves out the
/// option that names its hardware address. An advertisement of any other
/// address, from any other or to any other is dropped and notes nothing, as
/// is one that is no neighbour's own.
pub fn advertised(frame: Frame, config: &Config, own: Address) -> Decision {
    if answers_the_gateway_for_its_own(frame, config, own) {
        maps::asked6(own);
    }
    Decision::Drop(Reason::Neighbours)
}

fn answers_the_gateway_for_its_own(frame: Frame, config: &Config, own: Address) -> bool {
    let (Some(ip), Some(advertisement)) = (frame.ipv6(), frame.neighbour_advertisement()) else {
        return false;
    };
    let link_local = v6::link_local(own);
    ip.carried() >= size_of::<NeighbourAdvertisement>()
        && ip.hop_limit == v6::NEIGHBOURS_HOP_LIMIT
        && advertisement.icmp.code == 0
        && same(&ip.source, &link_local)
        && same(&advertisement.target, &link_local)
        && same(&ip.destination, &v6::link_local(config.gateway))
}

/// Makes the frame the gateway's answer `packet` to the machine at `own`,
/// and sends it back out of the machine's tap. The frame is to the machine's
/// own hardware address, whatever group the packet in it is for.
#[inline(always)]
fn answer<const N: usize>(
    ctx: &TcContext,
    config: &Config,
    own: Address,
    ifindex: u32,
    packet: &[u8; N],
) -> Decision {
    let mut ethernet = [0u8; ETHERNET];
    ethernet[..6].copy_from_slice(&hardware(own));
    ethernet[6..12].copy_from_slice(&hardware(config.gateway));
    ethernet[12..].copy_from_slice(&v6::ETHERTYPE);
    let written = ctx.change_tail((ETHERNET + N) as u32, 0).is_ok()
        && ctx.store(0, &ethernet, 0).is_ok()
        && ctx.store(ETHERNET, packet, 0).is_ok();
    if !written {
        return Decision::Drop(Reason::Rewriting);
    }
    Decision::Redirect { ifindex }
}
