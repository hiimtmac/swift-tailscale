// Match HKDFBenchmarks.swift; fixture construction is outside timing.
mod support;
use blake2::Blake2s256;
use hkdf::Hkdf;
use hmac::{Mac, SimpleHmac};
use std::hint::black_box;

#[inline(never)]
fn hmac_batch(inputs: &[u8], count: usize) -> usize {
    let mut total = 0;
    for input in inputs.as_chunks::<1024>().0 {
        let mut mac = SimpleHmac::<Blake2s256>::new_from_slice(&input[..32]).unwrap();
        mac.update(&input[..count]);
        let digest = mac.finalize().into_bytes();
        black_box(digest);
        total += usize::from(digest[0]) + usize::from(digest[31]);
    }
    total
}

#[inline(never)]
fn hkdf_batch(inputs: &[u8], count: usize) -> usize {
    let mut total = 0;
    for input in inputs.as_chunks::<1024>().0 {
        let kdf =
            Hkdf::<Blake2s256, SimpleHmac<Blake2s256>>::new(Some(&input[..32]), &input[32..64]);
        let mut output = [0; 96];
        kdf.expand(&[], &mut output[..count]).unwrap();
        black_box(output);
        total += usize::from(output[0]) + usize::from(output[count - 1]);
    }
    total
}

fn main() {
    let inputs: Vec<u8> = (0..256)
        .flat_map(|i| (0..1024).map(move |j| (i + j * 31) as u8))
        .collect();
    for (count, expected) in [(32, 63_869), (1024, 63_546)] {
        support::run(&format!("hmacBlake2s.{count}"), expected, || {
            hmac_batch(&inputs, count)
        });
    }
    for (count, expected) in [(32, 63_847), (64, 65_351), (96, 63_113)] {
        support::run(&format!("hkdfBlake2s.{count}"), expected, || {
            hkdf_batch(&inputs, count)
        });
    }
}
