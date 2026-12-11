#[path = "../benches/support/mod.rs"]
mod support;
use ts_kv_store::{Owner, store};
const OWNER: Owner = Owner("benchmark");
#[derive(Clone, PartialEq)]
pub struct Row {
    secondary: usize,
    value: usize,
}
store!(tables: {
    Rows(usize => Row; OWNER; index(secondary: usize)),
    PlainRows(usize => Row; OWNER),
});

#[inline(never)]
fn batched_updates() -> usize {
    let store = KvStore::new();
    let mut txn = store.begin_transaction(OWNER);
    for key in 0..128 {
        txn.Rows.insert(
            key,
            Row {
                secondary: (key * 73) % 128,
                value: key,
            },
        );
    }
    for key in 0..128 {
        txn.Rows
            .with_mut(&key, |value| {
                value.secondary += 128;
                value.value *= 2;
            })
            .unwrap();
    }
    let mut total = txn.Rows.len();
    for key in 128..256 {
        total += txn.Rows.indexes().secondary().get(&key).unwrap().1.value;
    }
    txn.commit().unwrap();
    total
}

#[inline(never)]
fn no_index() -> usize {
    let store = KvStore::new();
    let mut txn = store.begin_transaction(OWNER);
    for key in 0..128 {
        txn.PlainRows.insert(
            key,
            Row {
                secondary: (key * 73) % 128,
                value: key,
            },
        );
    }
    let mut total = 0;
    for key in 0..128 {
        total += txn.PlainRows.get(&key).unwrap().value;
    }
    txn.commit().unwrap();
    total + store.with_owner(OWNER).PlainRows.len()
}

#[inline(never)]
fn batch(commit: bool) -> usize {
    let store = KvStore::new();
    let mut txn = store.begin_transaction(OWNER);
    for key in 0..128 {
        txn.Rows.insert(
            key,
            Row {
                secondary: (key * 73) % 128,
                value: key,
            },
        );
    }
    let mut total = 0;
    for key in 0..128 {
        total += txn.Rows.indexes().secondary().get(&key).unwrap().1.value;
    }
    if commit {
        txn.commit().unwrap();
    } else {
        txn.rollback();
    }
    total + store.with_owner(OWNER).Rows.len()
}

#[inline(never)]
fn individual() -> usize {
    let store = KvStore::new();
    for key in 0..128 {
        store.with_owner(OWNER).Rows.insert(
            key,
            Row {
                secondary: (key * 73) % 128,
                value: key,
            },
        );
    }
    for key in 0..128 {
        store
            .with_owner(OWNER)
            .Rows
            .with_mut(&key, |value| {
                value.secondary += 128;
                value.value *= 2;
            })
            .unwrap();
    }
    let mut total = store.with_owner(OWNER).Rows.len();
    for key in 128..256 {
        total += store
            .with_owner(OWNER)
            .Rows
            .indexes()
            .secondary
            .get(&key)
            .unwrap()
            .1
            .value;
    }
    total
}

fn iterator_checks() {
    for raw in [false, true] {
        let store = KvStore::new();
        for key in 1..=2 {
            store.with_owner(OWNER).Rows.insert(
                key,
                Row {
                    secondary: key,
                    value: key,
                },
            );
        }
        if raw {
            store.with_owner(OWNER).Rows.with_iter_mut(|iter| {
                for (_, value) in iter {
                    value.secondary = 3 - value.secondary;
                }
            });
        } else {
            let mut txn = store.begin_transaction(OWNER);
            {
                txn.Rows.with_iter_mut(|iter| {
                    for (_, value) in iter {
                        value.secondary = 3 - value.secondary;
                    }
                });
            }
            assert_eq!(txn.Rows.indexes().secondary().get(&1).unwrap().0, 2);
            assert_eq!(txn.Rows.indexes().secondary().get(&2).unwrap().0, 1);
            txn.commit().unwrap();
        }
        assert_eq!(
            store
                .with_owner(OWNER)
                .Rows
                .indexes()
                .secondary
                .get(&1)
                .unwrap()
                .0,
            2
        );
        assert_eq!(
            store
                .with_owner(OWNER)
                .Rows
                .indexes()
                .secondary
                .get(&2)
                .unwrap()
                .0,
            1
        );
    }

    let store = KvStore::new();
    for key in 1..=2 {
        store.with_owner(OWNER).Rows.insert(
            key,
            Row {
                secondary: key,
                value: key,
            },
        );
    }
    let mut txn = store.begin_transaction(OWNER);
    let mut visited = None;
    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        txn.Rows.with_iter_mut(|iter| {
            let (key, value) = iter.next().unwrap();
            visited = Some(*key);
            value.secondary = 9;
            panic!("expected iterator cleanup regression");
        });
    }));
    assert!(failed.is_err());
    assert_eq!(txn.commit(), Err(ts_kv_store::Error::TransactionFailed));
    assert!(
        store
            .with_owner(OWNER)
            .Rows
            .indexes()
            .secondary
            .get(&9)
            .is_none()
    );
    assert_eq!(
        store
            .with_owner(OWNER)
            .Rows
            .indexes()
            .secondary
            .get(&visited.unwrap())
            .unwrap()
            .0,
        visited.unwrap()
    );
    println!("Iterator checks passed: raw/transactional key swap and failed-operation rollback.");
}

fn main() {
    if std::env::args().any(|arg| arg == "--iterator-checks") {
        iterator_checks();
        return;
    }
    support::run("store.commit128", 8256, || batch(true));
    support::run("store.rollback128", 8128, || batch(false));
    support::run("store.individual128", 16384, individual);
    support::run("store.batchedUpdates128", 16384, batched_updates);
    support::run("store.noIndex128", 8256, no_index);
}
