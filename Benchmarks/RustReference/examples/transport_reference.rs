// Replay uses the unmodified pinned source. Transport is the session.rs kernel,
// with caller-provided framing space instead of endpoint/PacketMut allocation.
#[allow(dead_code)]
#[path = "../../../.build/rust-reference/crates/net/protocol/ts_tunnel/src/replay.rs"]
mod replay;
#[path = "../benches/support/mod.rs"]
mod support;
use aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use replay::ReplayWindow;
use std::hint::black_box;

fn nonce(counter: u64) -> [u8; 12] {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&counter.to_le_bytes());
    nonce
}
fn encrypt(cipher: &ChaCha20Poly1305, counter: u64, packet: &mut [u8]) {
    let end = packet.len() - 16;
    let tag = cipher
        .encrypt_in_place_detached(&nonce(counter).into(), &[], &mut packet[16..end])
        .unwrap();
    packet[..4].copy_from_slice(&[4, 0, 0, 0]);
    packet[4..8].copy_from_slice(&2u32.to_le_bytes());
    packet[8..16].copy_from_slice(&counter.to_le_bytes());
    packet[end..].copy_from_slice(&tag);
}
fn decrypt(cipher: &ChaCha20Poly1305, window: &mut ReplayWindow, packet: &mut [u8]) -> bool {
    if packet.len() < 32 || packet[0] != 4 || packet[4..8] != 2u32.to_le_bytes() {
        return false;
    }
    let counter = u64::from_le_bytes(packet[8..16].try_into().unwrap());
    if !window.check(counter) {
        return false;
    }
    let end = packet.len() - 16;
    let tag: [u8; 16] = packet[end..].try_into().unwrap();
    if cipher
        .decrypt_in_place_detached(
            &nonce(counter).into(),
            &[],
            &mut packet[16..end],
            &tag.into(),
        )
        .is_err()
    {
        return false;
    }
    window.set(counter);
    true
}
fn hex(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "-".into();
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn fixtures() {
    println!(
        "// Generated from tailscale-rs v0.6.1 replay.rs and session.rs's RustCrypto transport kernel."
    );
    println!(
        "// Reproduce: scripts/references/fixtures.py write transport-session\nenum TransportVectors {{\n  static let records = \"\"\""
    );
    let cipher = ChaCha20Poly1305::new(&[7; 32].into());
    for size in [0, 1, 5, 6, 16, 63, 64, 65, 128, 1420] {
        for counter in [0, 1, 63, 64, 255, 256, u64::MAX - 16384, u64::MAX] {
            let plain: Vec<u8> = (0..size).map(|i| (i * 17 + 3) as u8).collect();
            let mut packet = vec![0; size + 32];
            packet[16..size + 16].copy_from_slice(&plain);
            encrypt(&cipher, counter, &mut packet);
            println!("    packet {counter} {} {}", hex(&plain), hex(&packet));
        }
    }
    let mut window = ReplayWindow::default();
    let mut random = 42u64;
    for i in 0..4096u64 {
        random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
        let counter = match i % 5 {
            0 => i * 3,
            1 => i.saturating_mul(3).saturating_sub(192),
            _ => (random >> 32) % (i * 3 + 1),
        };
        let accepted = window.check(counter);
        if accepted {
            window.set(counter);
        }
        println!("    replay {counter} {}", u8::from(accepted));
    }
    println!("    \"\"\"\n}}");
}
fn main() {
    if std::env::args().any(|arg| arg == "--fixtures") {
        fixtures();
        return;
    }
    support::run("tunnelTransport.replay", 4096, || {
        let mut window = ReplayWindow::default();
        let mut count = 0;
        for group in 0..512u64 {
            for offset in [7, 0, 6, 1, 5, 2, 4, 3] {
                let counter = black_box(group * 8 + offset);
                if window.check(counter) {
                    window.set(counter);
                    count += 1;
                }
                assert!(!window.check(counter));
            }
        }
        count
    });
    for size in [0, 64, 1420] {
        let name = format!("tunnelTransport.roundTrip{size}");
        support::run(&name, 128, || {
            let cipher = ChaCha20Poly1305::new(&[7; 32].into());
            // Match Swift's two directions and separate peer receiver ownership.
            black_box(ChaCha20Poly1305::new(&[9; 32].into()));
            let recv_cipher = ChaCha20Poly1305::new(&[7; 32].into());
            let mut window = ReplayWindow::default();
            let mut storage = [0u8; 1452];
            let mut count = 0;
            for counter in 0..128 {
                let packet = &mut storage[..size + 32];
                for (i, byte) in packet[16..size + 16].iter_mut().enumerate() {
                    *byte = (i * 17 + 3) as u8;
                }
                encrypt(&cipher, counter, packet);
                black_box(packet[16]);
                count += usize::from(decrypt(&recv_cipher, &mut window, packet));
                black_box(packet[16]);
            }
            count
        });
    }
}
