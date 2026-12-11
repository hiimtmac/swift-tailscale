#[path = "../benches/support/mod.rs"]
mod support;
use ts_disco_protocol::{CallMeMaybe, Packet, Ping, Pong};
use ts_keys::{DiscoPrivateKey, DiscoPublicKey, Export};
use zerocopy::IntoBytes;

fn key(byte: u8) -> DiscoPrivateKey {
    Export::<DiscoPrivateKey>::from_bytes([byte; 32]).import()
}
#[inline(never)]
fn checksum(bytes: &[u8]) -> usize {
    bytes.len() + bytes.iter().map(|b| usize::from(*b)).sum::<usize>()
}
fn seal(message: &[u8], sender: &DiscoPrivateKey, peer: &DiscoPublicKey) -> Vec<u8> {
    let mut bytes = vec![0; message.len() + 78];
    let packet = match message[0] {
        1 => Packet::init_from_bytes::<Ping>(&mut bytes, |p| {
            p.as_mut_bytes().copy_from_slice(&message[2..])
        }),
        2 => Packet::init_from_bytes::<Pong>(&mut bytes, |p| {
            p.as_mut_bytes().copy_from_slice(&message[2..])
        }),
        3 => Packet::init_from_bytes::<CallMeMaybe>(&mut bytes, |p| {
            p.as_mut_bytes().copy_from_slice(&message[2..])
        }),
        _ => unreachable!(),
    }
    .unwrap();
    packet.encrypt_in_place(sender, peer, [8; 24]).unwrap();
    bytes
}
#[inline(never)]
fn seal_batch(message: &[u8]) -> usize {
    let sender = key(1);
    let peer = key(2).public_key();
    (0..32)
        .map(|_| checksum(&seal(std::hint::black_box(message), &sender, &peer)))
        .sum()
}
#[inline(never)]
fn open_batch(packet: &[u8], reject: bool) -> usize {
    let receiver = key(2);
    let mut total = 0;
    for _ in 0..32 {
        let mut bytes = std::hint::black_box(packet).to_vec();
        let opened = Packet::from_encrypted_bytes_mut(&mut bytes)
            .unwrap()
            .decrypt_in_place(&receiver);
        match opened {
            Ok(message) => {
                assert!(!reject);
                total += checksum(&message.as_bytes()[78..]);
            }
            Err(error) => {
                assert!(reject && error == ts_disco_protocol::Error::CryptoFailed);
                total += 1;
            }
        }
    }
    total
}
fn main() {
    let mut endpoint = vec![7; 16];
    endpoint.extend_from_slice(&[4, 210]);
    let mut ping = vec![1, 0];
    ping.extend_from_slice(&[7; 12]);
    ping.extend_from_slice(&[9; 32]);
    let mut ping32 = ping.clone();
    ping32.extend_from_slice(&[0; 32]);
    let mut pong = vec![2, 0];
    pong.extend_from_slice(&[7; 12]);
    pong.extend_from_slice(&endpoint);
    let mut cmm = vec![3, 0];
    for _ in 0..8 {
        cmm.extend_from_slice(&endpoint);
    }
    let mut padded = ping;
    padded.extend_from_slice(&[0; 1200]);
    let sender = key(1);
    let peer = key(2).public_key();
    for (name, message) in ["ping32", "pong", "callMeMaybe8", "ping1200"]
        .into_iter()
        .zip([ping32, pong, cmm, padded])
    {
        let packet = seal(&message, &sender, &peer);
        support::run(
            &format!("discoCrypto.{name}.seal32"),
            32 * checksum(&packet),
            || seal_batch(&message),
        );
        support::run(
            &format!("discoCrypto.{name}.open32"),
            32 * checksum(&message),
            || open_batch(&packet, false),
        );
        if name == "ping32" {
            let mut altered = packet;
            altered[62] ^= 1;
            support::run("discoCrypto.reject32", 32, || open_batch(&altered, true));
        }
    }
}
