// Diagnostic only. No change to the end-to-end box benchmarks.
#[path = "../benches/support/mod.rs"]
mod support;
use crypto_box::{
    SalsaBox, SecretKey,
    aead::{Aead, AeadCore, rand_core::OsRng},
};
use std::hint::black_box;
use x25519_dalek::{PublicKey, StaticSecret};

#[inline(never)]
fn checksum(bytes: &[u8]) -> usize {
    bytes
        .iter()
        .fold(bytes.len(), |sum, &b| sum + usize::from(b))
}

fn main() {
    support::run("naclComponent.nonce32", 768, || {
        let mut total = 0;
        for _ in 0..32 {
            let nonce = SalsaBox::generate_nonce(&mut OsRng);
            black_box(&nonce);
            total += nonce.len();
        }
        total
    });
    let key = StaticSecret::from([1; 32]);
    let peer = PublicKey::from(&StaticSecret::from([2; 32]));
    let shared = key.diffie_hellman(&peer);
    support::run(
        "naclComponent.agreement32",
        32 * checksum(shared.as_bytes()),
        || {
            let mut result = 0;
            for _ in 0..32 {
                let shared = key.diffie_hellman(black_box(&peer));
                result += checksum(shared.as_bytes());
            }
            result
        },
    );
    // SalsaBox also precomputes HSalsa20. Swift deliberately retains that small
    // per-message derivation in its stateless production API; document this
    // difference rather than adding a cache just for this diagnostic.
    let cbox = SalsaBox::new(
        &SecretKey::from([2; 32]).public_key(),
        &SecretKey::from([1; 32]),
    );
    let nonce = [8; 24].into();
    for count in [32, 78, 1246, 65_536] {
        let message: Vec<u8> = (0..count).map(|i| (i * 31 + 19) as u8).collect();
        let sealed = cbox.encrypt(&nonce, message.as_slice()).unwrap();
        assert_eq!(cbox.decrypt(&nonce, sealed.as_slice()).unwrap(), message);
        support::run(
            &format!("naclComponent.{count}.seal32"),
            32 * checksum(&sealed),
            || {
                let mut result = 0;
                for _ in 0..32 {
                    let output = cbox.encrypt(&nonce, message.as_slice()).unwrap();
                    result += checksum(&output);
                    black_box(&output);
                }
                result
            },
        );
        support::run(
            &format!("naclComponent.{count}.open32"),
            32 * checksum(&message),
            || {
                let mut result = 0;
                for _ in 0..32 {
                    let output = cbox.decrypt(&nonce, sealed.as_slice()).unwrap();
                    result += checksum(&output);
                    black_box(&output);
                }
                result
            },
        );
    }
}
