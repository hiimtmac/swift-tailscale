#[path = "../benches/support/mod.rs"]
mod support;
use std::hint::black_box;
use ts_packet::PacketMut;

#[derive(Clone, Copy, PartialEq)]
enum Workload {
    Construct,
    Prepend,
    PrependHeadroom,
    Resize,
    SplitMutate,
    Snapshot,
}

#[inline(never)]
fn batch(payload: &[u8], workload: Workload) -> usize {
    let mut total = 0;
    for _ in 0..64 {
        let headroom = if workload == Workload::PrependHeadroom {
            5
        } else {
            0
        };
        let mut packet = PacketMut::with_capacity(payload.len() + headroom);
        packet.grow_back(headroom);
        packet.extend_from_slice(payload);
        match workload {
            Workload::Construct => total += packet.len() + packet[1499] as usize,
            Workload::Prepend | Workload::PrependHeadroom => {
                packet.truncate_front(headroom);
                packet.extend_front_from_slice(&[6, 0, 0, 0, 0]);
                total += packet.len() + packet[0] as usize + packet[packet.len() - 1] as usize;
            }
            Workload::Resize => {
                packet.resize(750);
                packet.resize(1500);
                total += packet.len() + packet[1499] as usize;
            }
            Workload::SplitMutate => {
                let mut prefix = packet.split_to(64);
                prefix[0] = prefix[0].wrapping_add(1);
                packet[0] = packet[0].wrapping_add(1);
                total += prefix.len() + packet.len() + prefix[0] as usize + packet[0] as usize;
                black_box(prefix);
            }
            Workload::Snapshot => {
                let frozen = packet.freeze();
                let retained = frozen.clone();
                total += frozen.len() + retained[1499] as usize;
                black_box(retained);
                black_box(frozen);
                continue;
            }
        }
        black_box(packet);
    }
    total
}

fn main() {
    let payload: Vec<u8> = (0..1500).map(|i| i as u8).collect();
    for (name, workload, checksum) in [
        ("construct", Workload::Construct, 110016),
        ("prepend", Workload::Prepend, 110720),
        ("prependHeadroom", Workload::PrependHeadroom, 110720),
        ("resize", Workload::Resize, 96000),
        ("splitMutate", Workload::SplitMutate, 100224),
        ("snapshot", Workload::Snapshot, 110016),
    ] {
        support::run(&format!("packetBuffer.{name}64"), checksum, || {
            batch(&payload, workload)
        });
    }
}
