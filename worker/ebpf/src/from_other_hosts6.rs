//! What other workers wrapped to this one over IPv6: nothing is taken yet,
//! and every frame is passed on to the program that drops it.

use aya_ebpf::bindings::tcx_action_base::TCX_NEXT;
use aya_ebpf::programs::TcContext;
use virtax_network_maps::{Config, Config6};

pub fn from_other_hosts(_ctx: &TcContext, _config: &Config, _config6: &Config6) -> i32 {
    TCX_NEXT
}
