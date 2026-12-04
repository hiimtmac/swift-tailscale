// Matched by BARTScaleBenchmarks.swift; 1,024 lookups per batch.
use super::support;
use ipnet::IpNet;
use std::net::IpAddr;
use ts_bart::{RoutingTable, Table};
fn address(id: usize, ipv4: bool, miss: bool) -> IpAddr {
    if ipv4 {
        [if miss { 11 } else { 10 }, (id / 256) as u8, id as u8, 1].into()
    } else {
        [
            if miss { 0x30 } else { 0x20 },
            1,
            0x0d,
            0xb8,
            (id / 256) as u8,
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
#[inline(never)]
fn lookup(table: &Table<usize>, queries: &[IpAddr]) -> usize {
    queries
        .iter()
        .map(|q| table.lookup(*q).copied().unwrap_or(0))
        .sum()
}
pub fn run() {
    for ipv4 in [true, false] {
        let bits = if ipv4 { 32 } else { 128 };
        let family = if ipv4 { 4 } else { 6 };
        for count in [0, 32, 4096] {
            let mut table = Table::EMPTY;
            for id in 0..count {
                table.insert(IpNet::new(address(id, ipv4, false), bits).unwrap(), id + 1);
            }
            let queries: Vec<_> = (0..1024)
                .map(|i| address((i * 4051) % count.max(1), ipv4, i % 4 == 0))
                .collect();
            let expected: usize = (0..1024)
                .map(|i| {
                    if count == 0 || i % 4 == 0 {
                        0
                    } else {
                        (i * 4051) % count + 1
                    }
                })
                .sum();
            support::run(
                &format!("bart.scale.host{count}v{family}"),
                expected,
                || lookup(&table, &queries),
            );
        }
        let zero: IpAddr = if ipv4 { [0; 4].into() } else { [0; 16].into() };
        let mut table = Table::EMPTY;
        for length in 0..=bits {
            table.insert(IpNet::new(zero, length).unwrap(), usize::from(length) + 1);
        }
        let queries: Vec<IpAddr> = (0..1024)
            .map(|i| {
                if ipv4 {
                    [0, 0, 0, i as u8].into()
                } else {
                    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i as u8].into()
                }
            })
            .collect();
        let expected: usize = (0..1024)
            .map(|i| usize::from(bits) + 1 - (8 - (i as u8).leading_zeros() as usize))
            .sum();
        support::run(&format!("bart.scale.chainv{family}"), expected, || {
            lookup(&table, &queries)
        });
    }
}
