//! What the host sends a machine over IPv6, decided where it leaves the
//! worker's device: the worker's own packets, and what the host routes to a
//! machine from the outside. Over IPv6 the host reaches the machines on its
//! own worker, and no other.

use aya_ebpf::programs::TcContext;
use virtax_network_maps::v6;
use virtax_network_maps::{Config, Config6, scope, wrapped};

use crate::decision::{Decision, Reason};
use crate::packet::{Frame, same};
use crate::{deliver, maps};

pub fn from_this_host(ctx: &TcContext, config: &Config, config6: &Config6) -> i32 {
    decide(ctx, config, config6).conclude(ctx, config)
}

fn decide(ctx: &TcContext, config: &Config, config6: &Config6) -> Decision {
    let Some(frame) = Frame::headers(ctx) else {
        return Decision::Drop(Reason::Short);
    };
    let Some(ip) = frame.ipv6() else {
        return Decision::Drop(Reason::Short);
    };
    // No machine's packet for another comes this way: each goes from tap to
    // tap or through the tunnel. So an address under the prefix that is not
    // the gateway's own is borne here only by a packet from outside that
    // lies about where it is from.
    if v6::within(&config6.prefix, &ip.source)
        && !same(&ip.source, &v6::global(&config6.prefix, config.gateway))
    {
        return Decision::Drop(Reason::MachinesAddressFromOutside);
    }
    if !v6::within(&config6.prefix, &ip.destination) {
        return Decision::Drop(Reason::NoRoute);
    }
    let Some(to) = v6::embedded(&ip.destination) else {
        return Decision::Drop(Reason::NoRoute);
    };
    let Some(net) = maps::net(to) else {
        return Decision::Drop(Reason::NoRoute);
    };
    // A packet from outside for a machine arrives at the worker the machine
    // is on, and an answer comes back to the worker that translated what
    // the machine sent. A worker takes from the tunnel only what a machine
    // sent a machine, so what was wrapped here for a machine elsewhere
    // would be dropped where it arrived: it is dropped here, where the
    // count says so on the host that sent it.
    if deliver::here(&net).is_none() {
        return Decision::Drop(Reason::NoRoute);
    }
    deliver::to_net(frame, config, &net, scope::CLUSTER, to, wrapped::NORMAL)
}
