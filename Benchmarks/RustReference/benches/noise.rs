// Calls the pinned ts_noise core; match NoiseBenchmarks.swift.
mod support;
use aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use std::hint::black_box;
use ts_noise::core::{Role, State};
use x25519_dalek::{PublicKey, StaticSecret};

const PROTOCOL: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";

#[inline(never)]
fn split_batch(peer: &PublicKey, mix_key: bool) -> usize {
    let mut total = 0;
    for _ in 0..64 {
        let mut state = State::new(PROTOCOL);
        if mix_key {
            state = state.mix_hash_and_key(peer);
        }
        let session = state.finish(Role::Initiator);
        let cipher =
            ChaCha20Poly1305::new_from_slice(session.initiator_to_responder.as_slice()).unwrap();
        let tag = cipher
            .encrypt_in_place_detached(&[0; 12].into(), &[], &mut [])
            .unwrap();
        black_box(tag);
        total += usize::from(tag[0]) + usize::from(tag[15]);
    }
    total
}

#[inline(never)]
fn seal_batch(
    local: &StaticSecret,
    peer: &PublicKey,
    plaintext: &[u8; 1280],
    count: usize,
) -> usize {
    let mut total = 0;
    for _ in 0..64 {
        let state = State::new(PROTOCOL);
        let mut buffer = *plaintext;
        let mut tag = [0; 16];
        let _state = state
            .mix_dh(local, peer)
            .mix_psk(&[11; 32])
            .seal(&mut buffer[..count], &mut tag);
        black_box(buffer);
        black_box(tag);
        total += usize::from(buffer[0]) + usize::from(tag[15]);
    }
    total
}

fn main() {
    let local = StaticSecret::from([7; 32]);
    let peer = PublicKey::from(&StaticSecret::from([9; 32]));
    let plaintext = std::array::from_fn(|i| (i * 31 + 19) as u8);
    support::run("noise.splitAndTag", 18_752, || split_batch(&peer, false));
    support::run("noise.mixKeySplitAndTag", 14_464, || {
        split_batch(&peer, true)
    });
    support::run("noise.dhPSKSeal.32", 19_968, || {
        seal_batch(&local, &peer, &plaintext, 32)
    });
    support::run("noise.dhPSKSeal.1280", 26_816, || {
        seal_batch(&local, &peer, &plaintext, 1280)
    });
}
