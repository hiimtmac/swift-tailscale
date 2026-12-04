#[path = "../benches/support/mod.rs"]
mod support;
use stun_rs::{
    MessageClass, StunMessageBuilder, TransactionId,
    attributes::stun::{Fingerprint, Software},
    methods::BINDING,
};

#[inline(never)]
fn read(bytes: &[u8]) -> usize {
    match ts_netcheck::stun::try_decode(bytes) {
        None => 1,
        Some((tx, address)) => {
            let last = match address.ip() {
                std::net::IpAddr::V4(ip) => ip.octets()[3],
                std::net::IpAddr::V6(ip) => ip.octets()[15],
            };
            usize::from(tx.as_bytes()[0]) + usize::from(address.port()) + usize::from(last)
        }
    }
}

// Exact ts_netcheck::stun::new_txn encoding with fixed transaction identity;
// random generation is excluded in both languages, not the allocation graph.
#[inline(never)]
fn write(byte: u8) -> usize {
    let request = StunMessageBuilder::new(BINDING, MessageClass::Request)
        .with_transaction_id(TransactionId::from([byte; 12]))
        .with_attribute(Software::new("tailnode").unwrap())
        .with_attribute(Fingerprint::default())
        .build();
    let encoder = stun_rs::MessageEncoderBuilder::default().build();
    let mut buffer = bytes::BytesMut::zeroed(128);
    let n = encoder.encode(&mut buffer, &request).unwrap();
    buffer.truncate(n);
    buffer.len() + buffer.iter().map(|b| usize::from(*b)).sum::<usize>()
}

fn main() {
    support::run("stun.request64", write(7) * 64, || {
        (0..64).map(|_| write(std::hint::black_box(7))).sum()
    });
    let mut mask = vec![0x21, 0x12, 0xa4, 0x42];
    mask.extend_from_slice(&[7; 12]);
    let mut v4 = vec![0, 0x20, 0, 8, 0, 1, 0xf5, 0x23];
    v4.extend([203, 0, 113, 7].iter().zip(&mask).map(|(a, b)| a ^ b));
    let mut v6 = vec![0, 0x20, 0, 20, 0, 2, 0xf5, 0x23];
    v6.extend(mask.iter().map(|b| 7 ^ b));
    let mut attributes = [0x77, 0x77, 0, 3, 1, 2, 3, 0].repeat(16);
    attributes.extend_from_slice(&v4);
    for (i, (name, attrs)) in ["ipv4", "ipv6", "attributes16", "truncated"]
        .into_iter()
        .zip([v4.clone(), v6, attributes, v4])
        .enumerate()
    {
        let length = (attrs.len() + if i == 3 { 4 } else { 0 }) as u16;
        let mut bytes = vec![1, 1];
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&mask);
        bytes.extend_from_slice(&attrs);
        support::run(
            &format!("stun.{name}.read64"),
            64 * if i == 3 { 1 } else { 54335 },
            || {
                (0..64)
                    .map(|_| read(&bytes[..std::hint::black_box(bytes.len())]))
                    .sum()
            },
        );
    }
}
