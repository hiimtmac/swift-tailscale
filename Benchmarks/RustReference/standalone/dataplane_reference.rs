#[path = "../benches/support/mod.rs"]
mod support;
use std::{collections::BTreeSet, fmt::Write, sync::Arc};
use ts_bart::RoutingTable;
use ts_dataplane::{
    DataPlane, PacketIdent, PacketType,
    overlay_router::{inbound, outbound},
};
use ts_packet::PacketMut;
use ts_packetfilter::{Filter, PacketInfo, filter::CapIter};
use ts_transport::{DynEndpoint, PeerId, UnderlayTransportId};
use ts_tunnel::{NodeKeyPair, PeerConfig};

fn packet(ipv6: bool) -> Vec<u8> {
    let mut p = vec![0; 128];
    p[0] = if ipv6 { 0x60 } else { 0x45 };
    p[if ipv6 { 5 } else { 3 }] = if ipv6 { 88 } else { 128 };
    p[if ipv6 { 6 } else { 9 }] = 17;
    p[if ipv6 { 8 } else { 12 }] = if ipv6 { 0xfd } else { 100 };
    p[if ipv6 { 23 } else { 15 }] = 1;
    p[if ipv6 { 24 } else { 16 }] = if ipv6 { 0xfd } else { 100 };
    p[if ipv6 { 39 } else { 19 }] = 2;
    let offset = if ipv6 { 40 } else { 20 };
    p[offset + 3] = 80;
    p[offset + 5] = if ipv6 { 88 } else { 108 };
    p
}
fn inspect(bytes: &[u8]) -> Option<(usize, PacketInfo)> {
    // Same unpadding boundary as DataPlane, without allocating an owned packet.
    let length = match bytes.first().map(|b| b >> 4) {
        Some(4) if bytes.len() >= 20 => u16::from_be_bytes([bytes[2], bytes[3]]) as usize,
        Some(6) if bytes.len() >= 40 => 40 + u16::from_be_bytes([bytes[4], bytes[5]]) as usize,
        _ => return None,
    };
    let sliced = etherparse::SlicedPacket::from_ip(bytes.get(..length)?).ok()?;
    let (proto, src, dst) = match sliced.net? {
        etherparse::NetSlice::Ipv4(ip) => (
            ip.payload().ip_number.0,
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        etherparse::NetSlice::Ipv6(ip) => (
            ip.payload().ip_number.0,
            ip.header().source_addr().into(),
            ip.header().destination_addr().into(),
        ),
        _ => return None,
    };
    let port = match sliced.transport {
        Some(etherparse::TransportSlice::Udp(udp)) => udp.destination_port(),
        Some(etherparse::TransportSlice::Tcp(tcp)) => tcp.destination_port(),
        _ => 0,
    };
    Some((
        length,
        PacketInfo {
            src,
            dst,
            ip_proto: ts_packetfilter::IpProto::new(proto as _),
            port,
        },
    ))
}
fn hex(bytes: &[u8]) -> String {
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}
fn address_hex(address: std::net::IpAddr) -> String {
    match address {
        std::net::IpAddr::V4(a) => hex(&a.octets()),
        std::net::IpAddr::V6(a) => hex(&a.octets()),
    }
}
fn fixtures() {
    let mut seeds = vec![];
    for ipv6 in [false, true] {
        for proto in [0, 1, 6, 17, 43, 44, 51, 58, 59, 60, 253] {
            let mut p = packet(ipv6);
            p[if ipv6 { 6 } else { 9 }] = proto;
            let offset = if ipv6 { 40 } else { 20 };
            if [0, 43, 44, 51, 60].contains(&proto) {
                p[offset] = 17;
                p[offset + 1] = if proto == 51 { 1 } else { 0 };
                let end = offset + if proto == 51 { 12 } else { 8 };
                p[end + 3] = 80;
                p[end + 5] = (128 - end) as u8;
            }
            if proto == 6 {
                p[offset + 12] = 0x50;
            }
            seeds.push(p);
        }
    }
    let mut inputs = BTreeSet::new();
    for seed in seeds {
        for length in [0, 1, 19, 20, 27, 28, 39, 40, 47, 48, 60, 127, 128] {
            inputs.insert(seed[..length].to_vec());
        }
        inputs.insert(seed.clone());
        for offset in 0..64 {
            for value in [0, 1, 7, 0x20, 0x40, 0xff] {
                let mut p = seed.clone();
                p[offset] = value;
                inputs.insert(p);
            }
        }
    }
    for p in inputs {
        let encoded = if p.is_empty() { "-".into() } else { hex(&p) };
        match inspect(&p) {
            Some((len, info)) => println!(
                "{encoded} {len} {} {} {} {}",
                address_hex(info.src),
                address_hex(info.dst),
                i64::from(info.ip_proto),
                info.port
            ),
            None => println!("{encoded} -"),
        }
    }
}
struct AllowUDP;
impl Filter for AllowUDP {
    fn match_for(&self, info: &PacketInfo, _caps: CapIter) -> Option<&str> {
        (info.port == 80 && info.ip_proto == ts_packetfilter::IpProto::new(17)).then_some("udp")
    }
}
fn flatten(output: impl IntoIterator<Item = Vec<PacketMut>>) -> Vec<PacketMut> {
    output.into_iter().flatten().collect()
}
fn assembled(payload: &[u8]) -> usize {
    let ka = NodeKeyPair::random();
    let kb = NodeKeyPair::random();
    let mut a = DataPlane::new(ka.clone());
    let mut b = DataPlane::new(kb.clone());
    a.wireguard
        .upsert_peer(PeerConfig::new(ts_tunnel::PeerId(1), kb.public, [0; 32]));
    b.wireguard
        .upsert_peer(PeerConfig::new(ts_tunnel::PeerId(1), ka.public, [0; 32]));
    let mut out = ts_bart::Table::default();
    out.insert(
        "0.0.0.0/0".parse().unwrap(),
        outbound::RouteAction::Wireguard(PeerId(1)),
    );
    a.or_out.swap(out);
    a.ur_out.table.insert(
        PeerId(1),
        (UnderlayTransportId(7), DynEndpoint::derp(kb.public)),
    );
    b.ur_out.table.insert(
        PeerId(1),
        (UnderlayTransportId(7), DynEndpoint::derp(ka.public)),
    );
    let mut incoming = ts_bart::Table::default();
    incoming.insert(
        "0.0.0.0/0".parse().unwrap(),
        inbound::RouteAction::ToOverlay(4.into()),
    );
    b.or_in.swap(incoming);
    let mut sources = ts_bart::Table::default();
    sources.insert("100.0.0.1/32".parse().unwrap(), PeerId(1));
    b.src_filter_in = Arc::new(sources);
    b.packet_filter = Arc::new(AllowUDP);
    let sent = a.process_outbound(vec![PacketMut::from(payload)]);
    let response = b.process_inbound(flatten(sent.to_peers.into_values()));
    let confirmation = a.process_inbound(flatten(response.to_peers.into_values()));
    assert_eq!(
        b.process_inbound(flatten(confirmation.to_peers.into_values()))
            .to_local
            .len(),
        1
    );
    let mut sum = 0;
    for _ in 0..32 {
        let sent = a.process_outbound(vec![PacketMut::from(payload)]);
        let received = b.process_inbound(flatten(sent.to_peers.into_values()));
        sum += received
            .to_local
            .into_values()
            .flatten()
            .map(|p| p.len())
            .sum::<usize>();
    }
    sum
}
fn classify_inputs() -> Vec<Vec<u8>> {
    let mut wg = vec![0; 16];
    wg[0] = 4;
    let mut disco = vec![0; 62];
    disco[..6].copy_from_slice(b"TS\xf0\x9f\x92\xac");
    let mut stun = vec![0; 20];
    stun[1] = 1;
    stun[4..8].copy_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    vec![wg, disco, stun, vec![255; 8]]
}
fn main() {
    if std::env::args().any(|s| s == "--fixtures") {
        fixtures();
        return;
    }
    let input = classify_inputs();
    support::run("dataplane.classify128", 192, || {
        (0..128)
            .map(
                |i| match PacketIdent::identify(std::hint::black_box(&input[i % 4])).ty {
                    PacketType::Wireguard => 1,
                    PacketType::Disco => 2,
                    PacketType::StunBinding => 3,
                    PacketType::Unknown => 0,
                },
            )
            .sum()
    });
    for ipv6 in [false, true] {
        let p = packet(ipv6);
        support::run(
            if ipv6 {
                "dataplane.inspect6x128"
            } else {
                "dataplane.inspect4x128"
            },
            26624,
            || {
                (0..128)
                    .map(|_| {
                        let (len, info) = inspect(std::hint::black_box(&p)).unwrap();
                        len + info.port as usize
                    })
                    .sum()
            },
        );
    }
    let payload = packet(false);
    support::run("dataplane.assembled32", 4096, || assembled(&payload));
}
