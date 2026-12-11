// Uses the exact SalsaBox backend of pinned ts_derp v0.6.1.
#[path = "../benches/support/mod.rs"]
mod support;
use crypto_box::{SalsaBox, SecretKey, aead::Aead};
use std::hint::black_box;

const INFO: &[u8] =
    br#"{"version":2,"tokenBucketBytesPerSecond":65536,"tokenBucketBytesBurst":131072}"#;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn vectors() {
    let alice = SecretKey::from([1; 32]);
    let bob = SecretKey::from([2; 32]);
    let sender = SalsaBox::new(&bob.public_key(), &alice);
    let receiver = SalsaBox::new(&alice.public_key(), &bob);
    let cases: &[&[u8]] = &[
        b"",
        b"hello DERP",
        br#"{"CanAckPings":false,"version":2}"#,
        INFO,
        br#"{"version":99,"TokenBucketBytesPerSecond":2147483648,"TokenBucketBytesBurst":-4}"#,
        b"{}",
        b"null",
        br#"{"version":"bad"}"#,
        b"not JSON",
        b"{}{}",
    ];
    for (i, message) in cases.iter().enumerate() {
        let nonce = [i as u8; 24];
        let ciphertext = sender.encrypt(&nonce.into(), *message).unwrap();
        assert_eq!(
            receiver
                .decrypt(&nonce.into(), ciphertext.as_slice())
                .unwrap(),
            *message
        );
        println!(
            "{} {} {} {} {}",
            hex(alice.public_key().as_bytes()),
            hex(bob.public_key().as_bytes()),
            hex(&nonce),
            if message.is_empty() {
                "-".into()
            } else {
                hex(message)
            },
            hex(&ciphertext)
        );
    }
}

#[inline(never)]
fn seal(input: &[u8], nonce: &[u8; 24]) -> usize {
    let key = SecretKey::from([1; 32]);
    let peer = SecretKey::from([2; 32]).public_key();
    let mut total = 0;
    for _ in 0..128 {
        let cbox = SalsaBox::new(&peer, &key);
        let output = cbox.encrypt(nonce.into(), input).unwrap();
        total += output.len() + usize::from(output[0]);
        black_box(&output);
    }
    total
}

#[inline(never)]
fn open(input: &[u8], nonce: &[u8; 24], decode: bool, reject: bool) -> usize {
    let key = SecretKey::from([2; 32]);
    let peer = SecretKey::from([1; 32]).public_key();
    let mut total = 0;
    for _ in 0..128 {
        let cbox = SalsaBox::new(&peer, &key);
        let result = cbox.decrypt(nonce.into(), input);
        if reject {
            assert!(result.is_err());
            total += 1;
        } else {
            let output = result.unwrap();
            if decode {
                let info: ts_derp::frame::ServerInfoPayload =
                    serde_json::from_slice(&output).unwrap();
                total += (info.version
                    + info.token_bucket_bytes_per_second.unwrap()
                    + info.token_bucket_bytes_burst.unwrap()) as usize;
                black_box(info);
            } else {
                total += output.len() + usize::from(output[0]);
                black_box(&output);
            }
        }
    }
    total
}

fn main() {
    if std::env::args().any(|arg| arg == "--vectors") {
        vectors();
        return;
    }
    let nonce = [3; 24];
    let cbox = SalsaBox::new(
        &SecretKey::from([2; 32]).public_key(),
        &SecretKey::from([1; 32]),
    );
    let encrypted = cbox.encrypt(&nonce.into(), INFO).unwrap();
    support::run(
        "derpHandshake.seal",
        128 * (encrypted.len() + usize::from(encrypted[0])),
        || seal(INFO, &nonce),
    );
    support::run(
        "derpHandshake.open",
        128 * (INFO.len() + usize::from(INFO[0])),
        || open(&encrypted, &nonce, false, false),
    );
    support::run(
        "derpHandshake.authenticatedInfo",
        128 * (2 + 65536 + 131072),
        || open(&encrypted, &nonce, true, false),
    );
    let mut altered = encrypted.clone();
    altered[0] ^= 1;
    support::run("derpHandshake.reject", 128, || {
        open(&altered, &nonce, false, true)
    });
}
