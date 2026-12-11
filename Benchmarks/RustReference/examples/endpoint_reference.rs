// Runs the pinned ts_tunnel endpoint unchanged, including packet queues and IDs.
#[path = "../benches/support/mod.rs"]
mod support;
use std::collections::HashMap;
use std::time::Instant;
use ts_keys::{Export, NodeKeyPair};
use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, PeerConfig, PeerId};

fn pair(a: &NodeKeyPair, b: &NodeKeyPair) -> (Endpoint, Endpoint) {
    let mut first = Endpoint::new(a.clone());
    let mut second = Endpoint::new(b.clone());
    first.upsert_peer(PeerConfig::new(PeerId(1), b.public, [3; 32]));
    second.upsert_peer(PeerConfig::new(PeerId(1), a.public, [3; 32]));
    (first, second)
}
fn wire(mut packets: HashMap<PeerId, Vec<PacketMut>>) -> Vec<PacketMut> {
    packets.remove(&PeerId(1)).unwrap()
}
fn establish(a: &mut Endpoint, b: &mut Endpoint, backlog: usize) -> usize {
    let packets = (0..backlog).map(|_| PacketMut::from(vec![7; 4])).collect();
    let init = a.send(Instant::now(), [(PeerId(1), packets)]);
    let response = b.recv(Instant::now(), wire(init.to_peers));
    let confirm = a.recv(Instant::now(), wire(response.to_peers));
    wire(b.recv(Instant::now(), wire(confirm.to_peers)).to_local).len()
}
fn main() {
    let a = Export::<NodeKeyPair>::from_bytes([1; 32]).import();
    let b = Export::<NodeKeyPair>::from_bytes([2; 32]).import();
    for backlog in [1, 64] {
        support::run(
            &format!("tunnelEndpoint.establish{backlog}"),
            16 * backlog.min(32),
            || {
                let mut count = 0;
                for _ in 0..16 {
                    let (mut first, mut second) = pair(&a, &b);
                    count += establish(&mut first, &mut second, backlog);
                }
                count
            },
        );
    }
    for length in [64, 1420] {
        support::run(
            &format!("tunnelEndpoint.roundTrip{length}"),
            length * 128,
            || {
                let (mut first, mut second) = pair(&a, &b);
                assert_eq!(establish(&mut first, &mut second, 1), 1);
                let payload: Vec<u8> = (0..length).map(|i| i as u8).collect();
                let mut count = 0;
                for _ in 0..128 {
                    let encrypted = first.send(
                        Instant::now(),
                        [(PeerId(1), vec![PacketMut::from(payload.as_slice())])],
                    );
                    let clear = wire(
                        second
                            .recv(Instant::now(), wire(encrypted.to_peers))
                            .to_local,
                    );
                    assert_eq!(clear.len(), 1);
                    let back = second.send(Instant::now(), [(PeerId(1), clear)]);
                    let result = wire(first.recv(Instant::now(), wire(back.to_peers)).to_local);
                    assert_eq!(result.len(), 1);
                    count += result[0].len();
                }
                count
            },
        );
    }
}
