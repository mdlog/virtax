#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![expect(
    internal_features,
    reason = "the BPF target has no atomic types, and a count shared by every processor needs an atomic add"
)]
#![expect(
    clippy::not_unsafe_ptr_arg_deref,
    reason = "aya's program macros hand the kernel's context pointer to a safe function"
)]

mod answer;
mod arp;
mod connected;
mod decision;
mod deliver;
mod dhcp;
mod egress;
mod egress6;
mod fabric;
mod from_other_hosts;
mod from_other_hosts6;
mod from_this_host;
mod from_this_host6;
mod hairpin;
mod machine;
mod machine6;
mod maps;
mod names;
mod ndp;
mod nodes;
mod outside6;
mod packet;
mod wrap;

use aya_ebpf::bindings::TC_ACT_SHOT;
use aya_ebpf::bindings::tcx_action_base::TCX_NEXT;
use aya_ebpf::macros::classifier;
use aya_ebpf::programs::TcContext;
use virtax_network_maps::reason;

#[classifier]
pub fn at_the_machine(ctx: TcContext) -> i32 {
    match maps::config() {
        Some(config) => machine::at_the_machine(ctx, config),
        None => not_configured(),
    }
}

/// The program in front of [`at_the_machine`] at a tap, when the cluster has
/// a prefix: it decides what a machine sends over IPv6 and passes every other
/// frame on untouched. Without it, or with IPv6 off, [`at_the_machine`] drops
/// IPv6 as it always did.
#[classifier]
pub fn at_the_machine_v6(ctx: TcContext) -> i32 {
    if !packet::is_ipv6(&ctx) {
        return TCX_NEXT;
    }
    match (maps::config(), maps::config6()) {
        (Some(config), Some(config6)) => machine6::at_the_machine(ctx, config, config6),
        _ => TCX_NEXT,
    }
}

/// The program at the tap of a net of a connected network: one of its own,
/// so that neither it nor the cluster's own runs out of the verifier's
/// stack for the other's sake.
#[classifier]
pub fn at_the_connected_machine(ctx: TcContext) -> i32 {
    let Some(config) = maps::config() else {
        return not_configured();
    };
    let ifindex = packet::fields(&ctx).ifindex;
    match maps::scoped_tap(ifindex) {
        Some(tap) => connected::at_the_machine(ctx, config, ifindex, tap),
        None => decision::Decision::Drop(decision::Reason::NoTap).conclude(&ctx, config),
    }
}

#[classifier]
pub fn from_other_hosts(ctx: TcContext) -> i32 {
    match maps::config() {
        Some(config) => from_other_hosts::from_other_hosts(&ctx, config),
        None => not_configured(),
    }
}

/// The program in front of [`from_other_hosts`] where the tunnel lets in what
/// other workers wrapped: it delivers the IPv6 a machine elsewhere sent to a
/// machine here and passes every other frame on untouched.
#[classifier]
pub fn from_other_hosts_v6(ctx: TcContext) -> i32 {
    if !packet::is_ipv6(&ctx) {
        return TCX_NEXT;
    }
    match (maps::config(), maps::config6()) {
        (Some(config), Some(config6)) => from_other_hosts6::from_other_hosts(&ctx, config, config6),
        _ => TCX_NEXT,
    }
}

#[classifier]
pub fn from_the_fabric(ctx: TcContext) -> i32 {
    match maps::config() {
        Some(config) => fabric::from_the_fabric(&ctx, config),
        None => not_configured(),
    }
}

/// The program where a device for names lets out what the names' sockets
/// of its routed network answer.
#[classifier]
pub fn from_the_names(ctx: TcContext) -> i32 {
    match maps::config() {
        Some(config) => names::answered(&ctx, config),
        None => not_configured(),
    }
}

#[classifier]
pub fn from_this_host(ctx: TcContext) -> i32 {
    match maps::config() {
        Some(config) => from_this_host::from_this_host(&ctx, config),
        None => not_configured(),
    }
}

/// The program in front of [`from_this_host`] where the worker's device lets
/// out what the host sends or routes to a machine over IPv6; every other
/// frame is passed on untouched.
#[classifier]
pub fn from_this_host_v6(ctx: TcContext) -> i32 {
    if !packet::is_ipv6(&ctx) {
        return TCX_NEXT;
    }
    match (maps::config(), maps::config6()) {
        (Some(config), Some(config6)) => from_this_host6::from_this_host(&ctx, config, config6),
        _ => TCX_NEXT,
    }
}

fn not_configured() -> i32 {
    maps::dropped(reason::NO_CONFIG);
    TC_ACT_SHOT
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 4] = *b"GPL\0";
