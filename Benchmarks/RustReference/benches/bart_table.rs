// Calls the unmodified reference selected in upstream.json, default LUT feature and Vec/Box storage.
mod bart_scale;
mod support;
use ipnet::IpNet;
use std::{hint::black_box, net::IpAddr};
use ts_bart::{
    BaseIndex, Child, DefaultNode, PrefixOps, PrefixOpsExt, PrefixReadOps, RouteModification,
    RoutingTable, RoutingTableExt, SimpleTable, Table,
};

struct Input {
    stored: IpNet,
    query: IpAddr,
    exact: IpNet,
    host: IpNet,
}

fn inputs(ipv4: bool) -> Vec<Input> {
    (0..1024)
        .map(|i| {
            let a = (i / 256) as u8;
            let b = i as u8;
            let (address, query): (IpAddr, IpAddr) = if ipv4 {
                (
                    [10, a, b, 0].into(),
                    [
                        if i % 4 == 0 { 11 } else { 10 },
                        if i % 4 == 1 { 4 } else { a },
                        b,
                        123,
                    ]
                    .into(),
                )
            } else {
                (
                    [0x20, 1, 0x0d, 0xb8, a, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0].into(),
                    [
                        if i % 4 == 0 { 0x30 } else { 0x20 },
                        1,
                        0x0d,
                        0xb8,
                        if i % 4 == 1 { 4 } else { a },
                        b,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        123,
                    ]
                    .into(),
                )
            };
            let length = if ipv4 { 24 } else { 64 };
            Input {
                stored: IpNet::new(address, length).unwrap(),
                query,
                exact: IpNet::new(query, length).unwrap().trunc(),
                host: IpNet::new(query, if ipv4 { 32 } else { 128 }).unwrap(),
            }
        })
        .collect()
}

fn make_table(inputs: &[Input]) -> Table<usize> {
    let mut table = Table::EMPTY;
    let address = inputs[0].stored.addr();
    table.insert(
        IpNet::new(address, if address.is_ipv4() { 8 } else { 32 }).unwrap(),
        1,
    );
    for (i, input) in inputs.iter().enumerate() {
        table.insert(input.stored, i + 2);
    }
    table
}

#[inline(never)]
fn lookup_batch(inputs: &[Input], table: &Table<usize>) -> usize {
    inputs
        .iter()
        .map(|i| table.lookup(i.query).copied().unwrap_or(0))
        .sum()
}
#[inline(never)]
fn contains_batch(inputs: &[Input], table: &Table<usize>) -> usize {
    inputs.iter().filter(|i| table.contains(i.query)).count()
}
#[inline(never)]
fn exact_batch(inputs: &[Input], table: &Table<usize>) -> usize {
    inputs
        .iter()
        .map(|i| table.lookup_prefix_exact(i.exact).copied().unwrap_or(0))
        .sum()
}
#[inline(never)]
fn prefix_batch(inputs: &[Input], table: &Table<usize>) -> usize {
    inputs
        .iter()
        .map(|i| {
            table
                .lookup_prefix_lpm(i.host)
                .map_or(0, |(p, v)| v + usize::from(p.prefix_len()))
        })
        .sum()
}
#[inline(never)]
fn insert_batch(inputs: &[Input]) -> usize {
    let mut table = make_table(inputs);
    let mut total = table.size();
    for (i, input) in inputs.iter().enumerate() {
        total += table.insert(input.stored, i + 2).unwrap_or(0);
    }
    total + table.lookup(inputs[1023].query).copied().unwrap_or(0)
}

fn make_simple(inputs: &[Input]) -> SimpleTable<usize> {
    let mut table = SimpleTable::EMPTY;
    let address = inputs[0].stored.addr();
    table.insert(
        IpNet::new(address, if address.is_ipv4() { 8 } else { 32 }).unwrap(),
        1,
    );
    for (i, input) in inputs.iter().enumerate() {
        table.insert(input.stored, i + 2);
    }
    table
}

#[inline(never)]
fn remove_batch(inputs: &[Input]) -> usize {
    let mut table = make_table(inputs);
    let mut total = table.size();
    for input in inputs {
        total += table.remove(input.stored).unwrap_or(0);
    }
    total + table.size()
}

#[inline(never)]
fn modify_batch(inputs: &[Input]) -> usize {
    let mut table = make_table(inputs);
    let mut total = table.size();
    for (i, input) in inputs.iter().enumerate() {
        total += table
            .modify(input.stored, |entry| {
                if let Some(value) = entry {
                    *value += 1;
                }
                RouteModification::Insert(i + 4)
            })
            .unwrap_or(0);
    }
    total + table.lookup(inputs[1023].query).copied().unwrap_or(0)
}

#[inline(never)]
fn all_batch(inputs: &[Input], table: &Table<usize>) -> usize {
    inputs
        .iter()
        .map(|input| table.lookup_all(input.query).copied().sum::<usize>())
        .sum()
}

#[inline(never)]
fn walk_batch(table: &SimpleTable<usize>) -> usize {
    table
        .root()
        .descendants(false)
        .map(|(path, child)| {
            path.len()
                + match child {
                    Child::Path(node) => node.prefix_count(),
                    Child::Leaf { value, .. } | Child::Fringe(value) => *value,
                }
        })
        .sum()
}

fn make_local_node(dense: bool) -> DefaultNode<usize> {
    let mut node = DefaultNode::EMPTY;
    for index in 1..=if dense { 255 } else { 1 } {
        node.insert_prefix(BaseIndex::new(index), usize::from(index));
    }
    node
}

#[inline(never)]
fn local_matches_batch(node: &DefaultNode<usize>) -> usize {
    (0..1024)
        .map(|i| {
            node.matching_prefixes((i * 73) as u8)
                .map(|(_, value)| *value)
                .sum::<usize>()
        })
        .sum()
}

fn check_pinned_quirks() {
    let mut table = Table::EMPTY;
    table.insert("10.1.0.0/16".parse().unwrap(), 16);
    assert_eq!(
        table.lookup_prefix("10.2.0.0/16".parse().unwrap()),
        Some(&16)
    );
    assert_eq!(
        table.lookup_prefix("10.0.0.0/8".parse().unwrap()),
        Some(&16)
    );
    let unmasked = "10.1.2.3/16".parse().unwrap();
    assert_eq!(table.lookup_prefix_exact(unmasked), None);
    table.insert("10.2.0.0/16".parse().unwrap(), 216);
    assert_eq!(table.lookup_prefix_exact(unmasked), Some(&16));
    assert_eq!(
        table.lookup_prefix_lpm("10.1.2.3/32".parse().unwrap()),
        Some((unmasked, &16))
    );
}

fn main() {
    bart_scale::run();
    check_pinned_quirks();
    let empty = DefaultNode::EMPTY;
    let sparse = make_local_node(false);
    let dense = make_local_node(true);
    let dense_expected = (0..1024)
        .map(|i| {
            let octet = (i * 73) & 255;
            (0..=7)
                .map(|length| (1 << length) + (octet >> (8 - length)))
                .sum::<usize>()
        })
        .sum();
    support::run("bart.table.localEmpty", 0, || {
        local_matches_batch(black_box(&empty))
    });
    support::run("bart.table.localSparse", 1024, || {
        local_matches_batch(black_box(&sparse))
    });
    support::run("bart.table.localDense", dense_expected, || {
        local_matches_batch(black_box(&dense))
    });
    let lookup_expected: usize = (0..1024)
        .map(|i| match i % 4 {
            0 => 0,
            1 => 1,
            _ => i + 2,
        })
        .sum();
    let exact_expected = lookup_expected - 256;
    let insert_expected = 1025 + (0..1024).map(|i| i + 2).sum::<usize>() + 1025;
    for ipv4 in [true, false] {
        let inputs = inputs(ipv4);
        let table = make_table(&inputs);
        let suffix = if ipv4 { 4 } else { 6 };
        let simple = make_simple(&inputs);
        support::run(
            &format!("bart.table.remove{suffix}"),
            insert_expected - 1024,
            || remove_batch(black_box(&inputs)),
        );
        support::run(
            &format!("bart.table.modify{suffix}"),
            insert_expected + 1026,
            || modify_batch(black_box(&inputs)),
        );
        support::run(
            &format!("bart.table.all{suffix}"),
            lookup_expected + 512,
            || all_batch(black_box(&inputs), black_box(&table)),
        );
        support::run(
            &format!("bart.table.walk{suffix}"),
            if ipv4 { 528906 } else { 531999 },
            || walk_batch(black_box(&simple)),
        );
        support::run(
            &format!("bart.table.lookup{suffix}"),
            lookup_expected,
            || lookup_batch(black_box(&inputs), black_box(&table)),
        );
        support::run(&format!("bart.table.contains{suffix}"), 768, || {
            contains_batch(black_box(&inputs), black_box(&table))
        });
        support::run(&format!("bart.table.exact{suffix}"), exact_expected, || {
            exact_batch(black_box(&inputs), black_box(&table))
        });
        let prefix_expected = lookup_expected
            + if ipv4 {
                256 * 8 + 512 * 24
            } else {
                256 * 32 + 512 * 64
            };
        support::run(
            &format!("bart.table.prefix{suffix}"),
            prefix_expected,
            || prefix_batch(black_box(&inputs), black_box(&table)),
        );
        support::run(
            &format!("bart.table.insert{suffix}"),
            insert_expected,
            || insert_batch(black_box(&inputs)),
        );
    }
}
