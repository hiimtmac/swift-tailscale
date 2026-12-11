// The MAC, message and timestamp modules below are the unmodified pinned source.
#[allow(dead_code)]
mod macs {
    use aead_candidate as aead;
    use blake2_candidate as blake2;
    use chacha20poly1305_candidate as chacha20poly1305;
    include!("../../../.build/rust-reference/crates/net/protocol/ts_tunnel/src/macs.rs");
}
#[allow(dead_code)]
#[path = "../../../.build/rust-reference/crates/net/protocol/ts_tunnel/src/messages.rs"]
mod messages;
mod support;
// Upstream test-only imports are unused under this harness-free benchmark.
#[allow(dead_code, unused_imports)]
#[path = "../../../.build/rust-reference/crates/net/protocol/ts_tunnel/src/time.rs"]
mod time;
use aead::{AeadInPlace, KeyInit};
use blake2::{
    Blake2sMac,
    digest::{FixedOutput, consts::U16},
};
use chacha20poly1305::ChaCha20Poly1305;
use std::hint::black_box;
use ts_keys::{NodePublicKey, X25519KeyPair};
use ts_noise::ikpsk2;
use x25519_dalek::{PublicKey, StaticSecret};
use zerocopy::IntoBytes;
fn key(value: u8) -> X25519KeyPair {
    let private = StaticSecret::from([value; 32]);
    X25519KeyPair {
        public: PublicKey::from(&private),
        private,
    }
}
fn main() {
    let a = key(7);
    let b = key(9);
    let peer = NodePublicKey::from_bytes(b.public.to_bytes());
    let receiver = macs::MACReceiver::new(&peer);
    let input: [u8; 116] = std::array::from_fn(|i| i as u8);
    support::run("tunnelHandshake.mac128", 1024, || {
        let mut count = 0;
        for _ in 0..1024 {
            let mut mac =
                <Blake2sMac<U16> as blake2::digest::Mac>::new_from_slice(&[7; 32]).unwrap();
            blake2::digest::Mac::update(&mut mac, black_box(&input));
            count += usize::from(black_box(mac.finalize_fixed())[0] != 0);
        }
        count
    });
    support::run("tunnelHandshake.macs", 1024, || {
        let sender = macs::MACSender::new(&peer);
        let mut count = 0;
        for _ in 0..1024 {
            let mut packet: [u8; 148] = std::array::from_fn(|i| i as u8);
            black_box(sender.write_macs(&mut packet));
            count += usize::from(receiver.verify_macs(black_box(&packet)));
        }
        count
    });
    let cookie_peer = NodePublicKey::from_bytes(std::array::from_fn(|i| (i * 3) as u8));
    let cookie = messages::CookieReply {
        nonce: std::array::from_fn(|i| (i * 5) as u8),
        cookie_sealed: COOKIE_CIPHERTEXT,
        ..Default::default()
    };
    let aad: [u8; 16] = std::array::from_fn(|i| (i * 7) as u8);
    support::run("tunnelHandshake.cookie", 128, || {
        let mut sender = macs::MACSender::new(&cookie_peer);
        let mut count = 0;
        for _ in 0..128 {
            sender.receive_cookie(black_box(&cookie), &aad);
            let mut packet = [0; 148];
            sender.write_macs(&mut packet);
            count += usize::from(black_box(&packet)[132..].iter().any(|b| *b != 0));
        }
        count
    });
    // Assembly and cryptographic handshake only. No endpoint/scheduler/transport I/O.
    support::run("tunnelHandshake.exchangeTransport", 16, || {
        let mut count = 0;
        for _ in 0..16 {
            let a_pub = NodePublicKey::from_bytes(a.public.to_bytes());
            let b_pub = NodePublicKey::from_bytes(b.public.to_bytes());
            let a_macs = macs::MACSender::new(&b_pub);
            let b_macs = macs::MACSender::new(&a_pub);
            let mut init = messages::HandshakeInitiation {
                sender_id: 1.into(),
                ..Default::default()
            };
            let timestamp: [u8; 12] = [0x40, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0];
            let sent = ikpsk2::SentHandshake::new(
                a.clone(),
                b.public,
                b"WireGuard v1 zx2c4 Jason@zx2c4.com",
                timestamp,
                &mut init.noise,
            );
            let mut init_packet: [u8; 148] = init.as_bytes().try_into().unwrap();
            a_macs.write_macs(&mut init_packet);
            black_box(&init_packet);
            assert!(macs::MACReceiver::new(&b_pub).verify_macs(&init_packet));
            let (received, _) = ikpsk2::ReceivedHandshake::new::<[u8; 12]>(
                &mut init.noise,
                b"WireGuard v1 zx2c4 Jason@zx2c4.com",
                b.clone(),
            )
            .unwrap();
            let mut resp = messages::HandshakeResponse {
                sender_id: 2.into(),
                receiver_id: 1.into(),
                ..Default::default()
            };
            let second = received.finish(&[11; 32], &mut resp.noise);
            let mut response_packet: [u8; 92] = resp.as_bytes().try_into().unwrap();
            b_macs.write_macs(&mut response_packet);
            black_box(&response_packet);
            assert!(macs::MACReceiver::new(&a_pub).verify_macs(&response_packet));
            let first = sent
                .try_finish(&mut resp.noise, a.clone(), &[11; 32])
                .unwrap_or_else(|_| panic!("valid response rejected"));
            let mut packet = [0u8; 32];
            packet[0] = 4;
            packet[4..8].copy_from_slice(&2u32.to_le_bytes());
            let tag = ChaCha20Poly1305::new_from_slice(first.initiator_to_responder.as_slice())
                .unwrap()
                .encrypt_in_place_detached(&[0; 12].into(), &[], &mut [])
                .unwrap();
            packet[16..].copy_from_slice(&tag);
            black_box(&packet);
            count += usize::from(
                ChaCha20Poly1305::new_from_slice(second.initiator_to_responder.as_slice())
                    .unwrap()
                    .decrypt_in_place_detached(&[0; 12].into(), &[], &mut [], &tag)
                    .is_ok(),
            );
        }
        count
    });
}

const COOKIE_CIPHERTEXT: [u8; 32] = [
    98, 252, 167, 191, 87, 218, 116, 243, 48, 47, 163, 167, 129, 59, 155, 116, 83, 137, 160, 86,
    124, 33, 25, 7, 226, 204, 122, 147, 175, 0, 12, 177,
];
