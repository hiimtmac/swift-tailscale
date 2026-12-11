// Match NativeCryptoBenchmarks.swift; fixture construction is outside timing.
mod support;
use aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use std::hint::black_box;
use x25519_dalek::{PublicKey, StaticSecret};

#[inline(never)]
fn agreement_batch(local: &StaticSecret, peer: &PublicKey) -> usize {
    let mut total = 0;
    for _ in 0..64 {
        black_box(peer);
        let shared = local.diffie_hellman(peer);
        let bytes = shared.as_bytes();
        black_box(bytes[0]);
        total += usize::from(bytes[0]) + usize::from(bytes[31]);
    }
    total
}

fn nonce(i: usize) -> [u8; 12] {
    let mut bytes = [0; 12];
    bytes[4] = i as u8;
    bytes
}

#[inline(never)]
fn seal_batch(cipher: &ChaCha20Poly1305, plaintext: &[u8; 1280], count: usize) -> usize {
    let mut total = 0;
    for i in 0..64 {
        let mut buffer = *plaintext;
        let tag = cipher
            .encrypt_in_place_detached(&nonce(i).into(), &[5; 32], &mut buffer[..count])
            .unwrap();
        black_box(buffer);
        black_box(tag);
        total += usize::from(buffer[0]) + usize::from(tag[15]);
    }
    total
}

#[inline(never)]
fn open_batch(cipher: &ChaCha20Poly1305, inputs: &[([u8; 1280], [u8; 16])], count: usize) -> usize {
    let mut total = 0;
    for (i, (input, tag)) in inputs.iter().enumerate() {
        let mut buffer = *input;
        cipher
            .decrypt_in_place_detached(&nonce(i).into(), &[5; 32], &mut buffer[..count], tag.into())
            .unwrap();
        black_box(buffer);
        total += usize::from(buffer[0]) + usize::from(buffer[count - 1]);
    }
    total
}

fn main() {
    let local = StaticSecret::from([7; 32]);
    let peer = PublicKey::from(&StaticSecret::from([9; 32]));
    support::run("nativeCrypto.agreement", 8384, || {
        agreement_batch(&local, &peer)
    });
    let cipher = ChaCha20Poly1305::new(&[7; 32].into());
    let plaintext: [u8; 1280] = std::array::from_fn(|i| (i * 31 + 19) as u8);
    for count in [32, 1280] {
        let inputs: Vec<_> = (0..64)
            .map(|i| {
                let mut buffer = plaintext;
                let tag = cipher
                    .encrypt_in_place_detached(&nonce(i).into(), &[5; 32], &mut buffer[..count])
                    .unwrap();
                (buffer, tag.into())
            })
            .collect();
        support::run(
            &format!("nativeCrypto.seal.{count}"),
            if count == 32 { 16_530 } else { 15_504 },
            || seal_batch(&cipher, &plaintext, count),
        );
        support::run(
            &format!("nativeCrypto.open.{count}"),
            64 * (19 + usize::from(plaintext[count - 1])),
            || open_batch(&cipher, &inputs, count),
        );
    }
}
