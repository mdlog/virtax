//! What a machine sends over IPv6, decided at its tap.
//!
//! A machine's address is its IPv4 address under the cluster's prefix
//! ([`v6::global`]), so every decision about a machine is made with what
//! the maps already say of that IPv4 address: no map holds a machine's IPv6
//! address. The one map of IPv6 prefixes names what no machine reaches of
//! the outside.

use aya_ebpf::programs::TcContext;
use virtax_network_maps::v6::{self, kind};
use virtax_network_maps::{Address, Config, Config6, hardware, scope, wrapped};

use crate::decision::{Decision, Reason};
use crate::egress6::{self, Leaving};
use crate::outside6::{self, Way};
use crate::packet::{self, Frame, Ipv6, same};
use crate::{deliver, maps, ndp};

pub fn at_the_machine(ctx: TcContext, config: &Config, config6: &Config6) -> i32 {
    decide(&ctx, config, config6).conclude(&ctx, config)
}

fn decide(ctx: &TcContext, config: &Config, config6: &Config6) -> Decision {
    let ifindex = packet::fields(ctx).ifindex;
    let Some(tap) = maps::tap(ifindex) else {
        return Decision::Drop(Reason::NoTap);
    };
    let Some(frame) = Frame::headers(ctx) else {
        return Decision::Drop(Reason::Short);
    };
    let (Some(ethernet), Some(ip)) = (frame.ethernet(), frame.ipv6()) else {
        return Decision::Drop(Reason::Short);
    };
    let own = tap.address;
    if !same(&ethernet.source, &hardware(own)) {
        return Decision::Drop(Reason::Spoofed);
    }
    // Neighbour discovery is answered here or dropped here, and never sent
    // on: one hidden behind an extension header is not seen as such, and
    // goes on only as any packet does, its hop limit one less than the 255
    // every receiver wants of neighbour discovery.
    if ip.next == v6::ICMP6 {
        let Some(icmp) = frame.icmp6() else {
            return Decision::Drop(Reason::Short);
        };
        match icmp.kind {
            kind::NEIGHBOUR_SOLICITATION => {
                return ndp::solicited(ctx, frame, config, config6, own, ifindex);
            }
            kind::ROUTER_SOLICITATION => {
                return ndp::asked(ctx, frame, config, config6, own, ifindex);
            }
            kind::NEIGHBOUR_ADVERTISEMENT => return ndp::advertised(frame, config, own),
            kind::ROUTER_ADVERTISEMENT | kind::REDIRECT => {
                return Decision::Drop(Reason::Neighbours);
            }
            _ => {}
        }
    }
    if v6::is_multicast(&ip.destination) {
        return Decision::Drop(Reason::Neighbours);
    }
    if !same(&ip.source, &v6::global(&config6.prefix, own)) {
        return Decision::Drop(Reason::Spoofed);
    }
    maps::seen(own);
    if v6::within(&config6.prefix, &ip.destination) {
        return to_a_machine(frame, ip, config, own);
    }
    // Everything else is for the outside, and goes into the host only when
    // the host would send it there. No map names each node and each of the
    // host's own addresses over IPv6, as the maps do over IPv4: the route
    // tells the host's own and its neighbours on the outside card's link,
    // and the worker names the prefixes a machine reaches nothing under
    // though the route leaves through that card's router, where the
    // cluster's other nodes and the operator's own network may be.
    if v6::never_outside(&ip.destination) || maps::never6(&ip.destination) {
        return Decision::Drop(Reason::Node);
    }
    if config6.outside == 0 {
        return Decision::Drop(Reason::NoWayOut);
    }
    match outside6::way(ctx, config, config6, ip) {
        Way::Out => {}
        Way::ThisHost => return Decision::Drop(Reason::Node),
        Way::NotOut => return Decision::Drop(Reason::NoWayOut),
        Way::Unknown => return Decision::Drop(Reason::Unlooked),
    }
    if !egress6::allows(maps::egress(own), &Leaving::of(frame, ip)) {
        return Decision::Drop(Reason::Egress);
    }
    deliver::to_the_host(frame, config)
}

/// What a machine sends to an address under the cluster's prefix: to the
/// machine whose IPv4 address is written in it, when that is one of the
/// sender's own network, as over IPv4. The gateway is the router between
/// them, so the packet's hop limit is one less on arrival.
#[inline(always)]
fn to_a_machine(frame: Frame, ip: &mut Ipv6, config: &Config, own: Address) -> Decision {
    let Some(to) = v6::embedded(&ip.destination) else {
        return Decision::Drop(Reason::NoRoute);
    };
    // The gateway's address under the prefix is the worker's own. Nothing
    // records what the worker opened to a machine over IPv6, so a machine
    // sends it nothing but the answer to an echo, which opens nothing.
    if same(&to, &config.gateway) {
        return if answers_an_echo(frame, ip) {
            deliver::to_the_host(frame, config)
        } else {
            Decision::Drop(Reason::Node)
        };
    }
    let Some(net) = maps::net(to) else {
        return Decision::Drop(Reason::NoRoute);
    };
    let one_network = maps::net(own).is_some_and(|sender| sender.network == net.network);
    if !one_network {
        return Decision::Drop(Reason::OtherNetwork);
    }
    if ip.hop_limit <= 1 {
        return Decision::Drop(Reason::HopLimit);
    }
    ip.hop_limit -= 1;
    deliver::to_net(frame, config, &net, scope::CLUSTER, to, wrapped::NORMAL)
}

fn answers_an_echo(frame: Frame, ip: &Ipv6) -> bool {
    ip.next == v6::ICMP6
        && frame
            .icmp6()
            .is_some_and(|icmp| icmp.kind == kind::ECHO_REPLY)
}
