#[path = "../benches/support/mod.rs"]
mod support;
use std::collections::HashMap;
use ts_bart::RoutingTable;
use ts_dataplane::{
    overlay_router::{inbound, outbound},
    underlay_router,
};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};

fn inputs(ipv6: bool, spread: bool) -> Vec<Vec<u8>> {
    (0..128)
        .map(|index| {
            let mut bytes = vec![index as u8; 128];
            bytes[0] = if ipv6 { 0x60 } else { 0x45 };
            let offset = if ipv6 { 24 } else { 16 };
            let width = if ipv6 { 16 } else { 4 };
            bytes[offset..offset + width].fill(0);
            bytes[offset] = if ipv6 { 0x20 } else { 10 };
            bytes[offset + width - 1] = if spread { (index % 16) as u8 } else { 0 };
            bytes
        })
        .collect()
}
fn prefix(slot: u32, ipv6: bool) -> String {
    if ipv6 {
        format!("2000::{slot:x}/128")
    } else {
        format!("10.0.0.{slot}/32")
    }
}
fn incoming(ipv6: bool) -> inbound::Router {
    let mut routes = ts_bart::Table::default();
    for slot in 0..16 {
        routes.insert(
            prefix(slot, ipv6).parse().unwrap(),
            if slot % 4 == 3 {
                inbound::RouteAction::Drop
            } else {
                inbound::RouteAction::ToOverlay(slot.into())
            },
        );
    }
    let mut router = inbound::Router::default();
    router.swap(routes);
    router
}
fn outgoing(ipv6: bool) -> outbound::Router {
    let mut routes = ts_bart::Table::default();
    for slot in 0..16 {
        let action = match slot % 4 {
            3 => outbound::RouteAction::Drop,
            2 => outbound::RouteAction::Loopback(slot.into()),
            _ => outbound::RouteAction::Wireguard(PeerId(slot)),
        };
        routes.insert(prefix(slot, ipv6).parse().unwrap(), action);
    }
    let mut router = outbound::Router::default();
    router.swap(routes);
    router
}
fn owned(inputs: &[Vec<u8>]) -> Vec<PacketMut> {
    inputs
        .iter()
        .map(|bytes| PacketMut::from(bytes.as_slice()))
        .collect()
}
fn sum_overlay(result: HashMap<OverlayTransportId, Vec<PacketMut>>) -> usize {
    result
        .iter()
        .map(|(id, packets)| {
            packets
                .iter()
                .map(|packet| packet.len() + packet[127] as usize + u32::from(*id) as usize)
                .sum::<usize>()
        })
        .sum()
}
#[inline(never)]
fn inbound_batch(router: &inbound::Router, inputs: &[Vec<u8>]) -> usize {
    sum_overlay(router.route(owned(inputs)))
}
#[inline(never)]
fn outbound_batch(router: &outbound::Router, inputs: &[Vec<u8>]) -> usize {
    let result = router.route(owned(inputs));
    result
        .to_wireguard
        .iter()
        .map(|(id, packets)| {
            packets
                .iter()
                .map(|packet| packet.len() + packet[127] as usize + id.0 as usize)
                .sum::<usize>()
        })
        .sum::<usize>()
        + sum_overlay(result.loopback)
}
fn underlay() -> underlay_router::outbound::Router {
    let mut router = underlay_router::outbound::Router::default();
    for peer in 0..16 {
        if peer % 4 != 3 {
            router.table.insert(
                PeerId(peer),
                (
                    UnderlayTransportId(peer / 2 % 2),
                    DynEndpoint::udp(([0, 0, 0, (peer / 4) as u8], 0).into()),
                ),
            );
        }
    }
    router
}
#[inline(never)]
fn underlay_batch(router: &underlay_router::outbound::Router, inputs: &[Vec<u8>]) -> usize {
    let batches: Vec<_> = (0..16)
        .map(|peer| (PeerId(peer as u32), owned(&inputs[peer * 8..peer * 8 + 8])))
        .collect();
    router
        .route(batches)
        .iter()
        .map(|((transport, endpoint), packets)| {
            let endpoint = match endpoint.as_udp().unwrap().ip() {
                std::net::IpAddr::V4(address) => u32::from(address),
                std::net::IpAddr::V6(_) => unreachable!(),
            };
            packets
                .iter()
                .map(|packet| {
                    packet.len() + packet[127] as usize + transport.0 as usize + endpoint as usize
                })
                .sum::<usize>()
        })
        .sum()
}
#[inline(never)]
fn packet_construction(inputs: &[Vec<u8>]) -> usize {
    owned(inputs)
        .iter()
        .map(|packet| packet.len() + packet[127] as usize)
        .sum()
}
fn destination_vectors() {
    for first in 0..=255u8 {
        for length in [0, 1, 19, 20, 21, 39, 40, 41, 64] {
            let mut bytes: Vec<u8> = (0..length).map(|i| (i as u8).wrapping_mul(37)).collect();
            if length > 0 {
                bytes[0] = first;
            }
            let packet = PacketMut::from(bytes);
            let encoded = match packet.get_dst_addr() {
                Some(std::net::IpAddr::V4(address)) => address
                    .octets()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                Some(std::net::IpAddr::V6(address)) => address
                    .octets()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>(),
                None => "-".to_string(),
            };
            println!("{first} {length} {encoded}");
        }
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--destination-vectors") {
        destination_vectors();
        return;
    }
    let four_same = inputs(false, false);
    let four_spread = inputs(false, true);
    let six_same = inputs(true, false);
    let six_spread = inputs(true, true);
    let in4 = incoming(false);
    let in6 = incoming(true);
    let out4 = outgoing(false);
    let out6 = outgoing(true);
    let underlay = underlay();
    let spread = (0..128)
        .filter(|i| i % 4 != 3)
        .map(|i| 128 + i + i % 16)
        .sum();
    let same = (0..128).map(|i| 128 + i).sum();
    let under = (0..128)
        .filter(|i| i / 8 % 4 != 3)
        .map(|i| 128 + i + i / 8 / 2 % 2 + i / 8 / 4)
        .sum();
    support::run("routing.inbound4.spread128", spread, || {
        inbound_batch(&in4, &four_spread)
    });
    support::run("routing.inbound6.spread128", spread, || {
        inbound_batch(&in6, &six_spread)
    });
    support::run("routing.outbound4.same128", same, || {
        outbound_batch(&out4, &four_same)
    });
    support::run("routing.outbound4.spread128", spread, || {
        outbound_batch(&out4, &four_spread)
    });
    support::run("routing.outbound6.same128", same, || {
        outbound_batch(&out6, &six_same)
    });
    support::run("routing.outbound6.spread128", spread, || {
        outbound_batch(&out6, &six_spread)
    });
    support::run("routing.packetConstruction128", same, || {
        packet_construction(&four_spread)
    });
    support::run("routing.underlay128", under, || {
        underlay_batch(&underlay, &four_spread)
    });
}
