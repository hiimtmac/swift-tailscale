// Calls the pinned ts_noise production APIs; match HandshakeBenchmarks.swift.
mod support;
use aead::{AeadInPlace, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use std::hint::black_box;
use ts_keys::X25519KeyPair;
use ts_noise::{ik, ikpsk2};
use x25519_dalek::{PublicKey, StaticSecret};

fn key(value: u8) -> X25519KeyPair {
    let private = StaticSecret::from([value; 32]);
    X25519KeyPair {
        public: PublicKey::from(&private),
        private,
    }
}

fn tag(key: &[u8]) -> [u8; 16] {
    ChaCha20Poly1305::new_from_slice(key)
        .unwrap()
        .encrypt_in_place_detached(&[0; 12].into(), &[], &mut [])
        .unwrap()
        .into()
}

#[inline(never)]
fn batch(initiator: &X25519KeyPair, responder: &X25519KeyPair, psk: bool) -> usize {
    let mut total = 0;
    for _ in 0..16 {
        let mut packet = [0; 108];
        let mut response = [0; 48];
        let (first, second) = if psk {
            let sent = ikpsk2::SentHandshake::new(
                initiator.clone(),
                responder.public,
                b"TEST HANDSHAKE",
                std::array::from_fn::<_, 12, _>(|i| i as u8),
                &mut packet,
            );
            black_box(packet);
            let (received, _) = ikpsk2::ReceivedHandshake::new::<[u8; 12]>(
                &mut packet,
                b"TEST HANDSHAKE",
                responder.clone(),
            )
            .unwrap();
            let second = received.finish(&[11; 32], &mut response);
            black_box(response);
            let first = sent
                .try_finish(&mut response, initiator.clone(), &[11; 32])
                .unwrap_or_else(|_| panic!("valid response rejected"));
            (first, second)
        } else {
            let sent = ik::SentHandshake::new(
                initiator.clone(),
                responder.public,
                b"TEST HANDSHAKE",
                &mut packet[..96],
            );
            black_box(packet);
            let received =
                ik::ReceivedHandshake::new(&mut packet[..96], b"TEST HANDSHAKE", responder)
                    .unwrap();
            let second = received.finish(&mut response);
            black_box(response);
            let first = sent
                .try_finish(&mut response, initiator.clone())
                .unwrap_or_else(|_| panic!("valid response rejected"));
            (first, second)
        };
        let first = tag(first.initiator_to_responder.as_slice());
        let second = tag(second.initiator_to_responder.as_slice());
        black_box(first);
        black_box(second);
        total += usize::from(first == second);
    }
    total
}

fn main() {
    let initiator = key(7);
    let responder = key(9);
    support::run("handshake.ik", 16, || batch(&initiator, &responder, false));
    support::run("handshake.ikpsk2", 16, || {
        batch(&initiator, &responder, true)
    });
}
