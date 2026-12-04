// Uses the exact reviewed ts_control_noise workspace rlib without changing manifests.
#[path = "../benches/support/mod.rs"]
mod support;
use bytes::BytesMut;
use std::hint::black_box;
use tokio_util::codec::{Decoder, Encoder};
use ts_control_noise::{Codec, Rx, Tx};

fn payload(count: usize) -> Vec<u8> {
    (0..count).map(|i| (i * 17 + 3) as u8).collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn fixtures() {
    // Notices remain in docs/source-header-notices.json and THIRD-PARTY-NOTICES.md#tailscale-rs.
    println!("// Generated from b44db0da ts_control_noise.");
    println!("let controlNoiseRustRecords: [(nonce: UInt64, count: Int, wire: String)] = [");
    let mut tx = Codec::<Tx>::from(chacha20poly1305::Key::from([7u8; 32]));
    for nonce in 0..=256 {
        let mut wire = BytesMut::new();
        tx.encode(payload(5), &mut wire).unwrap();
        if [0, 1, 255, 256].contains(&nonce) {
            println!("  ({nonce}, 5, \"{}\"),", hex(&wire));
        }
    }
    for count in [1, 4077, 4078, 16384] {
        let mut tx = Codec::<Tx>::from(chacha20poly1305::Key::from([7u8; 32]));
        let mut wire = BytesMut::new();
        tx.encode(payload(count), &mut wire).unwrap();
        println!("  (0, {count}, \"{}\"),", hex(&wire));
    }
    println!("]");
}
#[inline(never)]
fn roundtrip(payload: &[u8]) -> usize {
    let mut tx = Codec::<Tx>::from(chacha20poly1305::Key::from([7u8; 32]));
    let mut rx = Codec::<Rx>::from(chacha20poly1305::Key::from([7u8; 32]));
    let mut wire = BytesMut::new();
    let mut total = 0;
    for _ in 0..64 {
        tx.encode(black_box(payload), &mut wire).unwrap();
        while let Some(plain) = rx.decode(&mut wire).unwrap() {
            total += plain.len() + usize::from(plain[0]) + usize::from(plain[plain.len() - 1]);
            black_box(plain);
        }
    }
    total
}
fn main() {
    if std::env::args().any(|a| a == "--fixtures") {
        fixtures();
        return;
    }
    for count in [64, 4077, 16384] {
        let bytes = payload(count);
        let expected = 64
            * bytes
                .chunks(4077)
                .map(|p| p.len() + usize::from(p[0]) + usize::from(p[p.len() - 1]))
                .sum::<usize>();
        support::run(&format!("controlNoise.roundtrip.{count}"), expected, || {
            roundtrip(&bytes)
        });
    }
}
