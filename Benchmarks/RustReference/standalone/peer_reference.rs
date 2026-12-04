#[path = "../benches/support/mod.rs"]
mod support;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use ts_control::{Node, NodeStatus, StableNodeId, TailnetAddress};
use ts_keys::{DiscoPublicKey, ExportableKey, NodePublicKey};
use ts_runtime::peer_tracker::PeerDb;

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

#[inline(never)]
fn lookup(db: &PeerDb, keys: &[NodePublicKey], addresses: &[IpAddr]) -> usize {
    let mut result = 0;
    for index in 0..128 {
        result += db.has(&keys[index]).unwrap().0 as usize;
        result += db.has(&addresses[index]).unwrap().0 as usize;
    }
    result
}

#[inline(never)]
fn disco_keys(db: &PeerDb) -> usize {
    let mut result = 0;
    for index in 0..128 {
        let node = db.get(&ts_transport::PeerId(index)).unwrap().1;
        result += usize::from(node.disco_key.unwrap().export().as_bytes()[0]);
    }
    result
}

#[inline(never)]
fn replace(original: &[Node], replacements: &[Node]) -> usize {
    let mut db = PeerDb::default();
    for peer in original {
        db.upsert(peer);
    }
    let mut result = 0;
    for peer in replacements {
        result += db.upsert(peer).0 as usize;
    }
    for id in 0i64..128 {
        result += db.remove(&id).unwrap().0.0 as usize;
    }
    result + db.peers().len()
}

fn fixtures() {
    fn dump(db: &PeerDb, all: &[Vec<Node>; 2]) {
        for (variant, nodes) in all.iter().enumerate() {
            for (index, node) in nodes.iter().enumerate() {
                let v4 = IpAddr::from(node.tailnet_address.ipv4.addr());
                let v6 = IpAddr::from(node.tailnet_address.ipv6.addr());
                let disco = node.disco_key.unwrap();
                let fqdn = node.fqdn(false);
                let results = [
                    ("key", db.has(&node.node_key)),
                    ("disco", db.has(&disco)),
                    ("stable", db.has(&node.stable_id)),
                    ("control", db.has(&node.id)),
                    ("name", db.has(&fqdn)),
                    ("host", db.has(&node.hostname)),
                    ("v4", db.has(&v4)),
                    ("v6", db.has(&v6)),
                ];
                for (field, result) in results {
                    let value = result.map_or_else(|| "-".to_owned(), |id| id.0.to_string());
                    println!("q|{index}|{variant}|{field}|{value}");
                }
                let mut ids = db
                    .get_route(node.accepted_routes[2])
                    .map(|(id, _)| id.0)
                    .collect::<Vec<_>>();
                ids.sort_unstable();
                let text = ids.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
                println!("r|{index}|{variant}|{text}");
            }
        }
    }
    let all = [nodes(false), nodes(true)];
    let mut db = PeerDb::default();
    for (variant, nodes) in all.iter().enumerate() {
        for (index, node) in nodes.iter().enumerate() {
            let id = db.upsert(node);
            println!("u|{index}|{variant}|{}", id.0);
        }
        dump(&db, &all);
    }
    for index in (0i64..128).rev() {
        let (id, _) = db.remove(&index).unwrap();
        println!("d|{index}|{}", id.0);
    }
    dump(&db, &all);
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--fixtures") {
        fixtures();
        return;
    }
    let original = nodes(false);
    let replacements = nodes(true);
    let mut db = PeerDb::default();
    for peer in &original {
        db.upsert(peer);
    }
    let keys = original.iter().map(|p| p.node_key).collect::<Vec<_>>();
    let addresses = original
        .iter()
        .map(|p| p.tailnet_address.ipv4.addr().into())
        .collect::<Vec<_>>();
    support::run("peer.lookup128", 16256, || lookup(&db, &keys, &addresses));
    support::run("peer.discoKey128", 8128, || disco_keys(&db));
    support::run("peer.replace128", 16256, || {
        replace(&original, &replacements)
    });
}
