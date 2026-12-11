// Match Blake2sBenchmarks.swift; fixture construction is outside timing.
mod support;
use blake2::{Blake2s256, Digest};
use std::hint::black_box;

#[inline(never)]
fn batch(inputs: &[u8], count: usize, chunk: usize) -> usize {
    let mut total = 0;
    for input in inputs.as_chunks::<1024>().0 {
        let mut hash = Blake2s256::new();
        for part in input[..count].chunks(chunk) {
            hash.update(part);
        }
        let digest = hash.finalize();
        black_box(digest);
        total += usize::from(digest[0]) + usize::from(digest[31]);
    }
    total
}

fn main() {
    let inputs: Vec<u8> = (0..256)
        .flat_map(|i| (0..1024).map(move |j| (i + j * 31) as u8))
        .collect();
    for (name, count, chunk, expected) in [
        ("32", 32, 32, 68_256),
        ("64", 64, 64, 66_315),
        ("128", 128, 128, 66_426),
        ("1024", 1024, 1024, 66_075),
        ("1024Chunked", 1024, 31, 66_075),
    ] {
        support::run(&format!("blake2s.{name}"), expected, || {
            batch(&inputs, count, chunk)
        });
    }
}
