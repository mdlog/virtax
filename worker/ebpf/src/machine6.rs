//! What a machine sends over IPv6, decided at its tap.

use aya_ebpf::bindings::tcx_action_base::TCX_NEXT;
use aya_ebpf::programs::TcContext;
use virtax_network_maps::{Config, Config6};

pub fn at_the_machine(_ctx: TcContext, _config: &Config, _config6: &Config6) -> i32 {
    TCX_NEXT
}

pub fn from_this_host(_ctx: &TcContext, _config: &Config, _config6: &Config6) -> i32 {
    TCX_NEXT
}

pub fn from_other_hosts(_ctx: &TcContext, _config: &Config, _config6: &Config6) -> i32 {
    TCX_NEXT
}
