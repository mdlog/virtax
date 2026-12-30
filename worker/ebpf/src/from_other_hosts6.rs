//! What another worker wrapped to this one over IPv6: a machine's packet
//! for a machine of its own network.
//!
//! Over IPv4 the tunnel also carries what came through an ingress node, what
//! a machine that moved still sends, and the nets of connected networks.
//! None of those is carried over IPv6, so each is refused here by the kind
//! it was wrapped as, and the packet's two addresses must both be machines'.

use aya_ebpf::programs::TcContext;
use virtax_network_maps::v6::{self, Address6, Prefix};
use virtax_network_maps::{Address, Config, Config6, host, scope, wrapped};

use crate::decision::{Decision, Reason};
use crate::packet::{self, Frame};
use crate::{deliver, maps, wrap};

pub fn from_other_hosts(ctx: &TcContext, config: &Config, config6: &Config6) -> i32 {
    decide(ctx, config, config6).conclude(ctx, config)
}

fn decide(ctx: &TcContext, config: &Config, config6: &Config6) -> Decision {
    let traced = packet::fields(ctx).traced;
    let Some((wrapper, kind)) = wrap::wrapper(ctx, config, traced) else {
        return Decision::Drop(Reason::NotWrapped);
    };
    // A machine's packet is wrapped by the worker the machine is on, which
    // judged it at the tap. An ingress node wraps what came from outside,
    // and nothing from outside reaches a machine this way over IPv6.
    if !maps::underlay_is(wrapper, host::WORKER) {
        return Decision::Drop(Reason::UnknownSource);
    }
    // Every other kind says something of an IPv4 packet that it cannot say
    // of this one.
    if !matches!(kind, wrapped::NORMAL | wrapped::SENT_ON) {
        return Decision::Drop(Reason::NotIpv4);
    }
    let Some(frame) = Frame::headers(ctx) else {
        return Decision::Drop(Reason::Short);
    };
    let Some(ip) = frame.ipv6() else {
        return Decision::Drop(Reason::Short);
    };
    let (Some(from), Some(to)) = (
        machine(&config6.prefix, &ip.source),
        machine(&config6.prefix, &ip.destination),
    ) else {
        return Decision::Drop(Reason::NoRoute);
    };
    let (Some(sender), Some(net)) = (maps::net(from), maps::net(to)) else {
        return Decision::Drop(Reason::NoRoute);
    };
    if sender.network != net.network {
        return Decision::Drop(Reason::OtherNetwork);
    }
    // The gateway was the one router between the two machines where the
    // packet was wrapped, and its hop limit was lowered there.
    if deliver::here(&net).is_some() {
        return deliver::to_net(frame, config, &net, scope::CLUSTER, to, wrapped::NORMAL);
    }
    // The machine moved, and the worker that wrapped the packet has yet to
    // hear of it: sent on once to the worker the machine is on, and never
    // from there again.
    if kind == wrapped::SENT_ON {
        return Decision::Drop(Reason::SentOnTwice);
    }
    deliver::to_net(frame, config, &net, scope::CLUSTER, to, wrapped::SENT_ON)
}

/// The machine whose address under the cluster's prefix `address` is, as
/// the IPv4 address the maps know it by; none for an address that is not
/// under the prefix or is not made as a machine's is.
// Inlined: called, it returns no address in a register nothing was written to, which the verifier refuses to see read.
#[inline(always)]
fn machine(prefix: &Prefix, address: &Address6) -> Option<Address> {
    if v6::within(prefix, address) {
        v6::embedded(address)
    } else {
        None
    }
}
