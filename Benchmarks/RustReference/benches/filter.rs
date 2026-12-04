mod filter_scale;
mod support;
use ipnet::IpNet;
use std::net::IpAddr;
use ts_bart_packetfilter::BartFilter;
use ts_packetfilter::{
    BTreeFilter, DstMatch, Filter, FilterStorage, FilterStorageExt, IpProto, PacketInfo, Rule,
    Ruleset, SrcMatch,
};
fn address(id: usize, miss: bool) -> IpAddr {
    if id.is_multiple_of(2) {
        [if miss { 11 } else { 10 }, 0, id as u8, 1].into()
    } else {
        [
            if miss { 0x30 } else { 0x20 },
            1,
            0x0d,
            0xb8,
            0,
            id as u8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            1,
        ]
        .into()
    }
}
fn rules(count: usize) -> Ruleset {
    (0..count)
        .map(|id| {
            let ip = address(id, false);
            Rule {
                src: SrcMatch {
                    pfxs: vec![IpNet::new(ip, if ip.is_ipv4() { 24 } else { 64 }).unwrap()],
                    caps: vec![format!("cap-{id}")],
                },
                protos: vec![IpProto::TCP, IpProto::UDP],
                dst: vec![DstMatch {
                    ports: 80..=443,
                    ips: vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
                }],
            }
        })
        .collect()
}
fn packets(count: usize) -> Vec<PacketInfo> {
    (0..1024)
        .map(|i| PacketInfo {
            src: address(i % count, i % 4 == 0),
            dst: address((i + 1) % count, false),
            ip_proto: if i % 8 == 2 {
                IpProto::ICMP
            } else {
                IpProto::TCP
            },
            port: if i % 8 == 3 { 79 } else { 80 },
        })
        .collect()
}
#[inline(never)]
fn evaluate(filter: &impl Filter, packets: &[PacketInfo]) -> usize {
    packets
        .iter()
        .enumerate()
        .filter(|(i, p)| {
            let caps = if i % 4 == 1 { &["cap-0"][..] } else { &[][..] };
            filter.matches(p, &mut caps.iter().copied())
        })
        .count()
}
#[inline(never)]
fn update<F: Filter + FilterStorage + Default>(rules: &Ruleset, packets: &[PacketInfo]) -> usize {
    let mut filter = F::default();
    for _ in 0..2 {
        filter.insert("base", rules.iter().cloned());
    }
    filter.remove("base");
    filter.insert("next", rules.iter().cloned());
    let result = evaluate(&filter, packets);
    filter.clear();
    result
}
fn main() {
    filter_scale::run();
    for count in [32, 160] {
        let rules = rules(count);
        let packets = packets(count);
        let mut map = BTreeFilter::default();
        map.insert("base".into(), rules.clone());
        let mut bart = BartFilter::default();
        bart.insert("base", rules.clone());
        support::run(&format!("filter.map{count}"), 512, || {
            evaluate(&map, &packets)
        });
        support::run(&format!("filter.bart{count}"), 512, || {
            evaluate(&bart, &packets)
        });
        if count == 32 {
            support::run("filter.updateMap32", 512, || {
                update::<BTreeFilter>(&rules, &packets)
            });
            support::run("filter.updateBart32", 512, || {
                update::<BartFilter>(&rules, &packets)
            });
        }
    }
}
