// Matched peer-lookup workloads for the current tailscale-rs pin.
//
// tailscale-rs 850e4b73 removed `ts_runtime::peer_tracker::PeerDb`: peers live in
// `ts_runtime::kv`'s `Peers` table, which `ts_runtime` keeps private. This consumer
// declares the same table with `ts_kv_store::store!`: the schema and both BART index
// types below are copied from `crates/ts_runtime/src/kv.rs` at 850e4b73, and the
// operations follow `crates/ts_runtime/src/peer_tracker.rs` (`upsert_peer`, the
// control-ID delete of delta updates, and the node-key and tailnet-IP lookups).
// `peer_reference.rs` keeps the PeerDb workloads and the fixture transcripts of the
// historical b44db0d revision.
#[path = "../benches/support/mod.rs"]
mod support;
use core::{borrow::Borrow, hash::Hash, slice};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use smallvec::{SmallVec, smallvec};
use ts_bart::{RouteModification, RoutingTable, RoutingTableExt};
use ts_control::{Node, NodeStatus, StableNodeId, TailnetAddress};
use ts_keys::{DiscoPublicKey, ExportableKey, NodePublicKey};
use ts_kv_store::{
    TxnId,
    schema::index::{IndexMaintenance, MultiIndexRead, UniqueIndexRead},
    store,
};
use ts_transport::PeerId;

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("peer tracker");

store! {
    tables: {
        Peers(
            PeerId => Node;
            KV_OWNER;
            index(node_key: NodePublicKey; assert);
            index(stable_id: StableNodeId; assert);
            index(control_id: ts_control::NodeId = |node: &Node| Some(node.id); replace);
            index(hostname: String; replace);
            index(fqdn: String = |node: &Node| node.fqdn_opt(false); assert);
            index(disco_key: DiscoPublicKey = |node: &Node| node.disco_key);
            index(
                tailnet_ip: IpNet = |node: &Node| [node.tailnet_address.ipv4.into(), node.tailnet_address.ipv6.into()];
                custom(BartIpIndex)
            );
            index(route: IpNet = |node: &Node| node.accepted_routes.clone(); custom_multi(BartRouteIndex));
        ),
    }
}

type PeerIds = SmallVec<[PeerId; 2]>;

#[derive(Default)]
pub struct BartIpIndex(pub ts_bart::Table<PeerId>);

impl IndexMaintenance<IpNet, PeerId> for BartIpIndex {
    fn insert(&mut self, key: IpNet, base_key: PeerId, _txn_id: TxnId) {
        self.0.insert(key, base_key);
    }

    fn remove<R>(&mut self, key: &IpNet, base_key: &R, _txn_id: TxnId)
    where
        PeerId: Borrow<R>,
        R: ?Sized + Eq,
    {
        self.0.modify(*key, |id| match id {
            Some(id) if (*id).borrow() == base_key => RouteModification::Remove,
            _ => RouteModification::Noop,
        });
    }

    fn clear(&mut self, _txn_id: TxnId) {
        self.0.clear();
    }

    fn commit(&mut self, _txn_id: TxnId) {}
}

impl UniqueIndexRead<IpNet, PeerId> for BartIpIndex {
    fn get<Q>(&self, key: &Q, _txn_id: TxnId) -> Option<&PeerId>
    where
        IpNet: Borrow<Q>,
        Q: ?Sized + Hash + Eq + ToOwned<Owned = IpNet>,
    {
        self.0.lookup_prefix_exact(key.to_owned())
    }
}

#[derive(Default)]
pub struct BartRouteIndex(pub ts_bart::Table<PeerIds>);

impl IndexMaintenance<IpNet, PeerId> for BartRouteIndex {
    fn insert(&mut self, key: IpNet, base_key: PeerId, _txn_id: TxnId) {
        self.0.modify(key, |ids| match ids {
            Some(ids) => {
                if !ids.contains(&base_key) {
                    ids.push(base_key);
                }
                RouteModification::Noop
            }
            None => RouteModification::Insert(smallvec![base_key]),
        });
    }

    fn remove<R>(&mut self, key: &IpNet, base_key: &R, _txn_id: TxnId)
    where
        PeerId: Borrow<R>,
        R: ?Sized + Eq,
    {
        self.0.modify(*key, |ids| match ids {
            Some(ids) => {
                ids.retain(|id| Borrow::<R>::borrow(id) != base_key);
                if ids.is_empty() {
                    RouteModification::Remove
                } else {
                    RouteModification::Noop
                }
            }
            None => RouteModification::Noop,
        });
    }

    fn clear(&mut self, _txn_id: TxnId) {
        self.0.clear();
    }

    fn commit(&mut self, _txn_id: TxnId) {}
}

impl MultiIndexRead<IpNet, PeerId> for BartRouteIndex {
    type BaseKeys<'a> = slice::Iter<'a, PeerId>;

    fn get<Q>(&self, key: &Q, _txn_id: TxnId) -> Option<Self::BaseKeys<'_>>
    where
        IpNet: Borrow<Q>,
        Q: ?Sized + Hash + Eq + ToOwned<Owned = IpNet>,
    {
        self.0
            .lookup_prefix_exact(key.to_owned())
            .map(|ids| ids.iter())
    }
}

/// `peer_tracker::upsert_peer`. Upstream draws new peer IDs from a process-wide counter,
/// one store per process; each benchmark store here has its own counter, so a fresh
/// store numbers its peers from zero as a fresh node does.
fn upsert_peer(txn: &mut Transaction, peer: &Node, next: &mut u32) -> PeerId {
    txn.Peers
        .indexes()
        .stable_id()
        .upsert(&peer.stable_id, peer, || {
            let id = PeerId(*next);
            *next += 1;
            id
        })
}

/// The 128 peers of `peer_reference.rs`; replacements keep each stable and control ID
/// and change every key, name, address and route.
fn nodes(replacement: bool) -> Vec<Node> {
    (0u16..128)
        .map(|index| {
            let number = index + if replacement { 128 } else { 0 };
            let mut key = [1; 32];
            key[0] = number as u8;
            let ipv4 = Ipv4Addr::new(100, 64, 0, number as u8).into();
            let ipv6 = Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, number + 1).into();
            Node {
                id: index as i64,
                stable_id: StableNodeId(format!("stable-{index}")),
                hostname: format!("host{number}"),
                tailnet: Some("tail.ts.net".to_owned()),
                capability_version: Default::default(),
                status: NodeStatus::Unknown,
                node_capabilities: Default::default(),
                tags: vec![],
                tailnet_address: TailnetAddress { ipv4, ipv6 },
                node_key: NodePublicKey::from_bytes(key),
                node_key_expiry: None,
                machine_key: None,
                disco_key: Some(DiscoPublicKey::from_bytes(key)),
                tailnet_lock_key_signature: None,
                accepted_routes: vec![
                    ipv4.into(),
                    ipv6.into(),
                    format!("10.{number}.0.0/16").parse().unwrap(),
                ],
                underlay_addresses: vec![],
                derp_region: None,
            }
        })
        .collect()
}

/// Node-key and tailnet-IP lookups for 128 peers in one read transaction, as
/// `PeerTracker` answers each query (`peer_by_tailnet_ip_opt` uses the BART lookup).
/// The checksum sums the peer IDs found, as `peer_reference.rs` does.
#[inline(never)]
fn lookup(store: &KvStore, keys: &[NodePublicKey], addresses: &[IpAddr]) -> usize {
    let txn = store.begin_ro_transaction(KV_OWNER);
    let indexes = txn.Peers.indexes();
    let mut result = 0;
    for index in 0..128 {
        result += indexes.node_key.get(&keys[index]).unwrap().0.0 as usize;
        result += indexes.tailnet_ip.inner().0.lookup(addresses[index]).unwrap().0 as usize;
    }
    result
}

/// Each peer's disco key through the table, which returns an owned `Node`.
#[inline(never)]
fn disco_keys(store: &KvStore, ids: &[PeerId]) -> usize {
    let txn = store.begin_ro_transaction(KV_OWNER);
    let mut result = 0;
    for id in ids {
        let node = txn.Peers.get(id).unwrap();
        result += usize::from(node.disco_key.unwrap().export().as_bytes()[0]);
    }
    result
}

/// A full set of 128 peers, a delta replacing all of them by stable ID, then a delta
/// removing all of them by control ID, each committed like a `PeerTracker` update.
#[inline(never)]
fn replace(original: &[Node], replacements: &[Node]) -> usize {
    let store = KvStore::new();
    let mut next = 0;
    let mut txn = store.begin_transaction(KV_OWNER);
    for peer in original {
        upsert_peer(&mut txn, peer, &mut next);
    }
    txn.commit().unwrap();
    let mut result = 0;
    let mut txn = store.begin_transaction(KV_OWNER);
    for peer in replacements {
        result += upsert_peer(&mut txn, peer, &mut next).0 as usize;
    }
    txn.commit().unwrap();
    let mut txn = store.begin_transaction(KV_OWNER);
    for id in 0i64..128 {
        result += txn.Peers.indexes().control_id().delete(&id).unwrap().0 as usize;
    }
    let remaining = txn.Peers.len();
    txn.commit().unwrap();
    result + remaining
}

fn main() {
    let original = nodes(false);
    let replacements = nodes(true);
    let store = KvStore::new();
    let mut ids = Vec::with_capacity(original.len());
    {
        let mut next = 0;
        let mut txn = store.begin_transaction(KV_OWNER);
        for peer in &original {
            ids.push(upsert_peer(&mut txn, peer, &mut next));
        }
        txn.commit().unwrap();
    }
    let keys = original.iter().map(|p| p.node_key).collect::<Vec<_>>();
    let addresses = original
        .iter()
        .map(|p| p.tailnet_address.ipv4.addr().into())
        .collect::<Vec<_>>();
    support::run("peer.lookup128", 16256, || lookup(&store, &keys, &addresses));
    support::run("peer.discoKey128", 8128, || disco_keys(&store, &ids));
    support::run("peer.replace128", 16256, || {
        replace(&original, &replacements)
    });
}
