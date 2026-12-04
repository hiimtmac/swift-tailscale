// Inputs: tailscale-rs v0.6.1, ts_bitset/benches/bitset256.rs.
// Keep aligned with TailscaleBenchmarks/BitsetBenchmarks.swift.

use std::hint::black_box;
use std::time::{Duration, Instant};
use ts_bitset::Bitset256;

#[inline(never)]
fn rank(input: &[Bitset256]) -> usize {
    let positions = [255, 181, 117, 53, 1, 0];
    input
        .iter()
        .enumerate()
        .map(|(i, b)| b.rank256(positions[i % 6]))
        .sum()
}

#[inline(never)]
fn count(input: &[Bitset256]) -> usize {
    input.iter().map(Bitset256::count_ones).sum()
}

#[inline(never)]
fn bitwise(input: &[Bitset256]) -> usize {
    input
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let other = input[(i + 1) % input.len()];
            (*b | other).count_ones() + (*b & other).count_ones() + (!*b).count_ones()
        })
        .sum()
}

#[inline(never)]
fn search(input: &[Bitset256]) -> usize {
    input
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let other = &input[(i + 1) % input.len()];
            b.first_set().unwrap_or(256)
                + b.next_set(0).unwrap_or(256)
                + b.last_set().unwrap_or(256)
                + b.intersection_top(other).unwrap_or(256)
                + usize::from(b.intersects(other))
        })
        .sum()
}

#[inline(never)]
fn iteration(input: &[Bitset256]) -> usize {
    input.iter().flat_map(|b| b.bits()).sum()
}

#[inline(never)]
fn shifts(input: &[Bitset256]) -> usize {
    input
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let amount = (i % 257) as u32;
            b.unbounded_shl(amount).count_ones() + b.unbounded_shr(amount).count_ones()
        })
        .sum()
}

#[inline(never)]
fn set_clear(input: &[Bitset256]) -> usize {
    input
        .iter()
        .enumerate()
        .map(|(i, b)| {
            let mut bits = *b;
            bits.set(i % 256);
            bits.clear((i + 1) % 256);
            usize::from(bits.test(i % 256)) + bits.count_ones()
        })
        .sum()
}

type Kernel = fn(&[Bitset256]) -> usize;

fn main() {
    let patterns = [
        Bitset256::from([0xaa; 4]),
        Bitset256::from([0xfff; 4]),
        Bitset256::EMPTY,
        Bitset256::from([0, 0, 0, 1]),
        Bitset256::from([0, 0, 1, 0]),
        Bitset256::from([0, 1, 0, 0]),
        Bitset256::from([1, 0, 0, 0]),
    ];
    let input: Vec<_> = (0..1024).map(|i| patterns[i % patterns.len()]).collect();
    let kernels: [(&str, usize, Kernel); 7] = [
        ("rank256", 4_335, rank),
        ("countOnes", 9_992, count),
        ("bitwise", 272_136, bitwise),
        ("search", 593_564, search),
        ("iteration", 1_007_448, iteration),
        ("shifts", 10_027, shifts),
        ("setClear", 11_960, set_clear),
    ];
    for (name, expected, kernel) in kernels {
        let checksum = kernel(black_box(&input));
        assert_eq!(checksum, expected, "benchmark checksum mismatch");
        let mut samples = Vec::with_capacity(1_000_000);
        let run_start = Instant::now();
        while samples.len() < 1_000_000 && run_start.elapsed() < Duration::from_secs(3) {
            let start = Instant::now();
            black_box(kernel(black_box(&input)));
            samples.push(start.elapsed());
        }
        samples.sort_unstable();
        let median = samples[samples.len().div_ceil(2) - 1];
        println!(
            "bitset.{name}: p50_ns={} samples={} checksum={checksum} allocations=not_instrumented",
            median.as_nanos(),
            samples.len()
        );
    }
}
