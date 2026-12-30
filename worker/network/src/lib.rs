pub mod advertise;
mod announce;
mod boundary;
mod conntrack;
mod edge;
mod entries;
mod error;
mod forward;
mod here;
mod model;
mod naming;
mod netlink;
mod network;
mod outside;
mod programs;
mod shut;
mod single_node;
mod system;
#[cfg(test)]
mod tests;

pub use edge::edge_programs;
pub use entries::{egress_entries, lets_reach};
pub use error::Error;
pub use forward::{Dropping, look_at_the_forward_path};
pub use model::{
    Action, Block, Block6, CardName, ConnectedRoute, Connections, Edge, Egress, Endpoint, Flow,
    HostKind, HostRoute, Ipv6, Ipv6Outside, NetRoute, NetworkId, Outside, OutsideFlow, Place,
    Ports, Position, Protocol, PublicFlow, PublicRoute, ReplyRoute, Routes, Rule, Scope, Settings,
    TapName, Target, Transport, Vni,
};
pub use naming::{
    all_ready as names_devices_ready, device as names_device, ready as names_device_ready,
};
pub use network::{
    Carried, Counted, DEVICE, Due6, FABRIC_TUNNEL, FoundTap, HardwareLooked, HardwareWanted,
    Ipv6Written, Marks, Network, OwnBounds, TUNNEL, connections_of, keep_the_hardware,
    seed_own_openings, sweep_own_openings,
};
pub use programs::programs;
pub use single_node::{
    SERVED_HERE, SingleNodePorts, SingleNodeSide, hand_across, masquerade_span, port_span,
    reserved_by_up, single_node_programs, take_back, widest_outside,
};
pub use virtax_network_maps::v6::Prefix as Ipv6Prefix;
pub use virtax_network_maps::{MOST_RULES, MTU, PIN_DIRECTORY, SINGLE_NODE_PIN_DIRECTORY};

/// Whether the host has the worker's outside table as it was last written
/// (the rule for `card`, and the set of exactly `nets`): read from nft, by a
/// caller that holds no lock of the network's.
///
/// # Errors
///
/// When nft cannot be run.
pub use outside::keep_unanswered_at_the_edge;

pub fn outside_holds(
    card: &CardName,
    nets: &std::collections::BTreeSet<std::net::Ipv4Addr>,
    unanswered: bool,
) -> Result<bool, Error> {
    outside::holds(card, nets, unanswered)
}

/// Whether the host has what the worker last wrote for its machines' IPv6:
/// its table as it was written, and the card the device it was when the
/// programs were told of it. Read from nft, by a caller that holds no lock
/// of the network's.
///
/// # Errors
///
/// When nft cannot be run.
pub fn ipv6_holds(written: &Ipv6Written) -> Result<bool, Error> {
    let card = written
        .ipv6
        .card
        .as_ref()
        .and_then(|card| system::index(card.as_str()));
    Ok(card == written.card && outside::holds6(&written.ipv6, DEVICE, &written.published)?)
}
