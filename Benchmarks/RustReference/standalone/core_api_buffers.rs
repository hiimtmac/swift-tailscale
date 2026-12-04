#[path = "../benches/support/mod.rs"]
mod support;
use std::hint::black_box;
use ts_packet::PacketMut;

// Matched owned-packet construction and explicit array copy. Rust's public
// socket returns Bytes directly; the copy case measures an equivalent extra
// conversion, not a cost the Rust API itself requires.
#[inline(never)]
fn batch(payload: &[u8], snapshot: bool) -> usize {
    let mut result = 0;
    for _ in 0..64 {
        let mut packet = PacketMut::with_capacity(payload.len() + 32);
        packet.grow_back(16);
        packet.extend_from_slice(payload);
        packet.grow_back(16);
        packet.truncate_front(16);
        packet.truncate(payload.len());
        if snapshot {
            let bytes = packet.to_vec();
            result += bytes.len() + bytes[bytes.len() - 1] as usize;
            black_box(bytes);
        } else {
            result += packet.len() + packet[packet.len() - 1] as usize;
        }
        black_box(packet);
    }
    result
}

#[inline(never)]
fn direct_batch(payload: &[u8]) -> usize {
    let mut result = 0;
    for _ in 0..64 {
        let bytes = payload.to_vec();
        result += bytes.len() + bytes[bytes.len() - 1] as usize;
        black_box(bytes);
    }
    result
}

fn main() {
    let payload = vec![42; 1500];
    support::run("coreAPI.arrayDirect64", 98_688, || direct_batch(&payload));
    for (name, snapshot) in [("packetControl", false), ("arraySnapshot", true)] {
        support::run(&format!("coreAPI.{name}64"), 98_688, || {
            batch(&payload, snapshot)
        });
    }
}
