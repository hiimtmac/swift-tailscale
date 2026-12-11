// Matched by FilterScaleBenchmarks.swift; setup is outside the measured batch.
use super::support;
use ipnet::IpNet;
use std::net::IpAddr;
use ts_bart_packetfilter::BartFilter;
use ts_packetfilter::{
    BTreeFilter, DstMatch, Filter, FilterStorageExt, IpProto, PacketInfo, Rule, SrcMatch,
};

fn address(id: usize, miss: bool) -> IpAddr {
    let hi = (id / 256) as u8;
    let lo = id as u8;
    if id.is_multiple_of(2) {
        [if miss { 11 } else { 10 }, hi, lo, 1].into()
    } else {
        [
            if miss { 0x30 } else { 0x20 },
            1,
            0x0d,
            0xb8,
            hi,
            lo,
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
fn prefix(ip: IpAddr) -> IpNet {
    IpNet::new(ip, if ip.is_ipv4() { 32 } else { 128 }).unwrap()
}
fn rules(count: usize) -> Vec<Rule> {
    (0..count)
        .map(|id| {
            let ip = address(id, false);
            Rule {
                src: SrcMatch {
                    pfxs: vec![prefix(ip)],
                    caps: vec![format!("cap-{id}")],
                },
                protos: vec![IpProto::TCP, IpProto::UDP],
                dst: vec![
                    DstMatch {
                        ports: if id.is_multiple_of(2) {
                            443..=443
                        } else {
                            1000..=1999
                        },
                        ips: vec![
                            IpNet::new(ip, if ip.is_ipv4() { 8 } else { 32 })
                                .unwrap()
                                .trunc(),
                        ],
                    },
                    DstMatch {
                        ports: 53..=53,
                        ips: vec![prefix(address(id ^ 1, false))],
                    },
                ],
            }
        })
        .collect()
}
#[inline(never)]
fn evaluate(filter: &impl Filter, packets: &[PacketInfo], caps: &[&str], named: bool) -> usize {
    if named {
        packets
            .iter()
            .map(|p| {
                filter
                    .match_for(p, &mut caps.iter().copied())
                    .map_or(0, str::len)
            })
            .sum()
    } else {
        packets
            .iter()
            .filter(|p| filter.matches(p, &mut caps.iter().copied()))
            .count()
    }
}
pub fn run() {
    for (name, count) in [
        ("boundary64", 64),
        ("boundary65", 65),
        ("mixed1024", 1024),
        ("lateHit1024", 1024),
        ("sourceMiss1024", 1024),
        ("portMiss1024", 1024),
        ("capability1024", 1024),
        ("named1024", 1024),
    ] {
        let rules = rules(count);
        let mut map = BTreeFilter::default();
        let mut bart = BartFilter::default();
        for (group, rules) in rules.chunks(64).enumerate() {
            let name = format!("set-{}", group + 100);
            map.insert(name.clone(), rules.to_vec());
            bart.insert(&name, rules.to_vec());
        }
        let mixed = matches!(
            name,
            "boundary64" | "boundary65" | "mixed1024" | "named1024"
        );
        let capability = name == "capability1024";
        let named = name == "named1024";
        let caps = if capability { vec!["cap-1023"] } else { vec![] };
        let packets: Vec<_> = (0..1024)
            .map(|i| {
                let id = if mixed { i % count } else { count - 1 };
                PacketInfo {
                    src: address(
                        id,
                        (mixed && i % 4 == 0) || capability || name == "sourceMiss1024",
                    ),
                    dst: address(id, false),
                    ip_proto: if mixed && i % 4 == 1 {
                        IpProto::ICMP
                    } else {
                        IpProto::TCP
                    },
                    port: if (mixed && i % 4 == 2) || name == "portMiss1024" {
                        79
                    } else if id.is_multiple_of(2) {
                        443
                    } else {
                        1500
                    },
                }
            })
            .collect();
        // Verify every decision and name, not only the timed aggregate.
        for (i, packet) in packets.iter().enumerate() {
            let grant = if mixed {
                i % 4 == 3
            } else {
                matches!(name, "lateHit1024" | "capability1024")
            };
            let id = if mixed { i % count } else { count - 1 };
            let expected = grant.then(|| format!("set-{}", id / 64 + 100));
            assert_eq!(
                map.match_for(packet, &mut caps.iter().copied()),
                expected.as_deref()
            );
            assert_eq!(
                bart.match_for(packet, &mut caps.iter().copied()),
                expected.as_deref()
            );
        }
        let expected = if named {
            256 * 7
        } else if mixed {
            256
        } else if matches!(name, "lateHit1024" | "capability1024") {
            1024
        } else {
            0
        };
        support::run(&format!("filter.scale.map.{name}"), expected, || {
            evaluate(&map, &packets, &caps, named)
        });
        support::run(&format!("filter.scale.bart.{name}"), expected, || {
            evaluate(&bart, &packets, &caps, named)
        });
    }
}
