// Calls pinned framing/body types and the same PacketMut conversion as Client::recv_one.
#[path = "../benches/support/mod.rs"]
mod support;
use bytes::BytesMut;
use std::hint::black_box;
use tokio_util::codec::{Decoder, Encoder};
use ts_derp::frame::{Codec, RawFrame, RecvPacket, SendPacket};
use ts_keys::NodePublicKey;
use ts_packet::PacketMut;
use zerocopy::IntoBytes;

fn checksum(key: NodePublicKey, packet: &PacketMut) -> usize {
    let bytes: &[u8] = packet.as_ref();
    bytes.len()
        + usize::from(key.as_bytes()[0])
        + usize::from(bytes[0])
        + usize::from(bytes[bytes.len() - 1])
}
#[inline(never)]
fn receive(input: &[u8], retained: bool) -> usize {
    let mut source = BytesMut::from(input);
    let mut packets = Vec::new();
    let mut total = 0;
    for _ in 0..128 {
        let frame = Codec.decode(&mut source).unwrap().unwrap();
        let (recv, payload) = frame.get().as_type::<RecvPacket>().unwrap();
        let packet = PacketMut::from(payload);
        if retained {
            packets.push((recv.src, packet));
        } else {
            total += checksum(recv.src, &packet);
        }
        black_box(total);
    }
    source.clear();
    source.extend_from_slice(&[0xff; 64]);
    for (key, packet) in &packets {
        total += checksum(*key, packet);
    }
    total
}
#[inline(never)]
fn send(payload: &[u8], key: NodePublicKey) -> usize {
    let mut total = 0;
    for _ in 0..128 {
        // Match the owned-per-message serialization kernel, not FramedWrite's buffering.
        let mut output = BytesMut::new();
        let body = SendPacket { dest: key };
        let frame = RawFrame::from_body(&body, payload.len()).unwrap();
        Codec.encode((frame, payload), &mut output).unwrap();
        total += output.len()
            + usize::from(output[5])
            + usize::from(output[37])
            + usize::from(output[output.len() - 1]);
        black_box(output.as_ref());
    }
    total
}
fn main() {
    let key = NodePublicKey::from_bytes([9; 32]);
    for length in [64, 1420] {
        let payload: Vec<u8> = (0..length).map(|i| (i * 31 + 7) as u8).collect();
        let mut input = BytesMut::new();
        for _ in 0..128 {
            let body = RecvPacket { src: key };
            let frame = RawFrame::from_body(&body, payload.len()).unwrap();
            Codec
                .encode((frame, payload.as_slice()), &mut input)
                .unwrap();
        }
        let expected = 128 * (length + 9 + 7 + usize::from(payload[length - 1]));
        for retained in [false, true] {
            let mode = if retained { "retain" } else { "receive" };
            support::run(&format!("derpPacket.{mode}{length}"), expected, || {
                receive(&input, retained)
            });
        }
        support::run(
            &format!("derpPacket.send{length}"),
            expected + 128 * 37,
            || send(&payload, key),
        );
    }
}
