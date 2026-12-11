// Verifies a historical edge case against the reference selected in upstream.json.
use ts_bart::{RoutingTable, SimpleTable};

#[test]
#[should_panic(expected = "internal error: entered unreachable code")]
fn mixed_stack_exact_exhaustion() {
    let mut table = SimpleTable::EMPTY;
    table.insert("::/40".parse().unwrap(), 40);
    table.insert("::1/128".parse().unwrap(), 128);
    let _ = table.lookup_prefix_exact("0.0.0.0/32".parse().unwrap());
}

#[test]
fn mutation_truncates_and_compresses() {
    use ts_bart::{RouteModification, RoutingTableExt};
    let mut table = SimpleTable::EMPTY;
    table.insert("10.1.0.0/16".parse().unwrap(), 1);
    table.insert("10.2.0.0/16".parse().unwrap(), 2);
    assert_eq!(table.remove("10.2.3.4/16".parse().unwrap()), Some(2));
    assert_eq!(table.root().stats().leaf_count, 1);
    assert_eq!(table.root().stats().prefix_count, 0);
    assert_eq!(table.root().stats().fringe_count, 0);
    let old = table.modify("10.1.2.3/16".parse().unwrap(), |entry| {
        *entry.unwrap() += 10;
        RouteModification::Remove
    });
    assert_eq!(old, Some(11));
    assert_eq!(table.size(), 0);
    assert!(table.root().is_empty());
}

#[test]
fn mixed_stack_mutation_exhaustion_does_not_call_callback() {
    use ts_bart::{RouteModification, RoutingTableExt};
    let mut table = SimpleTable::EMPTY;
    table.insert("::/40".parse().unwrap(), 40);
    table.insert("::1/128".parse().unwrap(), 128);
    let prefix = "0.0.0.0/32".parse().unwrap();
    assert_eq!(table.remove(prefix), None);
    let mut calls = 0;
    assert_eq!(
        table.modify(prefix, |_| {
            calls += 1;
            RouteModification::Insert(32)
        }),
        None
    );
    assert_eq!(calls, 0);
    assert_eq!(table.size(), 2);
}

#[test]
fn mixed_family_leaf_expansion_counts_actual_replacement() {
    use ts_bart::{RouteModification, RoutingTableExt};
    let mut table = SimpleTable::EMPTY;
    table.insert("8.0.0.0/16".parse().unwrap(), 1);
    assert_eq!(
        table.modify("0800::/16".parse().unwrap(), |entry| {
            assert!(entry.is_none());
            RouteModification::Insert(2)
        }),
        Some(1)
    );
    assert_eq!(table.size(), 1);
    assert_eq!(table.remove("8.0.0.0/16".parse().unwrap()), Some(2));
    assert_eq!(table.size(), 0);
}
