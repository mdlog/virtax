//! A net's egress rules, asked about what it sends to the outside over IPv6.
//!
//! A rule's block is of IPv4 addresses. A rule for every address (a block
//! with no bit set in its mask) speaks for IPv6 too; a rule for some
//! addresses says nothing of an IPv6 destination, either way. So where over
//! IPv4 a packet no rule matches leaves, over IPv6 it does not: otherwise a
//! net allowed out to a few addresses would be let out to all of IPv6.

use virtax_network_maps::v6;
use virtax_network_maps::{Egress, MOST_RULES, Rule, protocol, verdict};

use crate::egress::NO_PORT;
use crate::packet::{Frame, Ipv6};

pub struct Leaving {
    /// What the packet's header says it carries.
    pub next: u8,
    pub port: u32,
}

impl Leaving {
    pub fn of(frame: Frame, ip: &Ipv6) -> Self {
        let port = match ip.next {
            v6::TCP | v6::UDP => frame.ports6().map_or(NO_PORT, |ports| {
                u32::from(u16::from_be_bytes(ports.destination))
            }),
            _ => NO_PORT,
        };
        Self {
            next: ip.next,
            port,
        }
    }
}

/// A net without its verdict yet lets nothing out, as over IPv4.
pub fn allows(egress: Option<&Egress>, leaving: &Leaving) -> bool {
    let Some(egress) = egress else {
        return false;
    };
    match egress.verdict {
        verdict::EVERYTHING => true,
        verdict::RULES => first_match(egress, leaving),
        _ => false,
    }
}

/// The protocol the rules know what a packet carries by, with ICMPv6 as
/// their ICMP. None for anything else, an extension header among them: no
/// header is walked to what lies behind it, and a rule about ports is never
/// passed by a packet whose ports were not read.
fn known(next: u8) -> Option<u8> {
    match next {
        v6::TCP => Some(protocol::TCP),
        v6::UDP => Some(protocol::UDP),
        v6::ICMP6 => Some(protocol::ICMP),
        _ => None,
    }
}

fn first_match(egress: &Egress, leaving: &Leaving) -> bool {
    let Some(carried) = known(leaving.next) else {
        return false;
    };
    let count = usize::from(egress.count);
    let mut at = 0;
    while at < MOST_RULES && at < count {
        let rule = &egress.rules[at];
        if matches(rule, carried, leaving.port) {
            return rule.allow != 0;
        }
        at += 1;
    }
    false
}

fn matches(rule: &Rule, carried: u8, port: u32) -> bool {
    rule.block.mask == [0; 4]
        && (rule.protocol == protocol::ANY || rule.protocol == carried)
        && ports(rule, port)
}

fn ports(rule: &Rule, port: u32) -> bool {
    if rule.first == 0 && rule.last == u16::MAX {
        return true;
    }
    port != NO_PORT && u32::from(rule.first) <= port && port <= u32::from(rule.last)
}
