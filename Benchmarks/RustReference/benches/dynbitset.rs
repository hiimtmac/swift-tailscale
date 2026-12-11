// ts_dynbitset v0.6.1 workloads.
// Keep aligned with TailscaleBenchmarks/DynBitsetBenchmarks.swift.

use std::hint::black_box;
use std::time::{Duration, Instant};
use ts_bitset::{BitsetDyn, BitsetStatic};
use ts_dynbitset::DynBitset;

fn make_inputs(width: usize) -> Vec<DynBitset> {
    (0..1024)
        .map(|i| DynBitset::from_iter([i % width, (i * 7 + 3) % width, width - 1]))
        .collect()
}

#[inline(never)]
fn queries(input: &[DynBitset], width: usize) -> usize {
    input
        .iter()
        .enumerate()
        .map(|(i, b)| {
            b.count_ones()
                + usize::from(b.test(i % width))
                + b.next_set(i % width).unwrap_or(width)
                + b.first_set().unwrap_or(width)
                + b.last_set().unwrap_or(width)
        })
        .sum()
}

#[inline(never)]
fn iteration(input: &[DynBitset], _width: usize) -> usize {
    input.iter().flat_map(|b| b.bits()).sum()
}

#[inline(never)]
fn algebra(input: &[DynBitset], _width: usize) -> usize {
    let mut result = DynBitset::empty();
    let mut total = 0;
    for (i, bits) in input.iter().enumerate() {
        result.clear_all();
        result.union_inplace(bits);
        result.intersect_inplace(&input[(i + 1) % input.len()]);
        total += result.count_ones();
    }
    total
}

#[inline(never)]
fn mutation(_input: &[DynBitset], width: usize) -> usize {
    let mut result: DynBitset = DynBitset::empty();
    let mut total = 0;
    for i in 0..1024 {
        result.clear_all();
        result.set(width - 1);
        result.set(i % width);
        result.clear(width - 1);
        total += result.count_ones() + usize::from(result.test(i % width));
    }
    total
}

#[inline(never)]
fn clone_and_shrink(input: &[DynBitset], _width: usize) -> usize {
    let mut total = 0;
    for bits in input {
        let mut copy = bits.clone();
        copy.zero_from(64);
        copy.shrink_to_fit();
        total += copy.count_ones();
    }
    total
}

// Match the same low-bit observation in all three Swift component probes.
#[inline(never)]
fn clone_only(input: &[DynBitset], _width: usize) -> usize {
    let mut total = 0;
    for (i, bits) in input.iter().enumerate() {
        let copy = bits.clone();
        total += usize::from(copy.test(i % 64));
    }
    total
}

#[inline(never)]
fn clone_zero_from(input: &[DynBitset], _width: usize) -> usize {
    let mut total = 0;
    for (i, bits) in input.iter().enumerate() {
        let mut copy = bits.clone();
        copy.zero_from(64);
        total += usize::from(copy.test(i % 64));
    }
    total
}

#[inline(never)]
fn clone_shrink_probe(input: &[DynBitset], _width: usize) -> usize {
    let mut total = 0;
    for (i, bits) in input.iter().enumerate() {
        let mut copy = bits.clone();
        copy.zero_from(64);
        copy.shrink_to_fit();
        total += usize::from(copy.test(i % 64));
    }
    total
}

type Kernel = fn(&[DynBitset], usize) -> usize;

fn main() {
    let dense: Vec<DynBitset> = (0..1024).map(|_| DynBitset::from_iter(0..64)).collect();
    let inline = make_inputs(64);
    let heap = make_inputs(4097);
    let kernels: [(&str, usize, usize, Kernel); 13] = [
        ("heap.cloneOnly", 4097, 64, clone_only),
        ("heap.cloneZeroFrom", 4097, 64, clone_zero_from),
        ("heap.cloneShrinkProbe", 4097, 64, clone_shrink_probe),
        ("heap.cloneShrink", 4097, 82, clone_and_shrink),
        ("inline.queries", 64, 123232, queries),
        ("heap.queries", 4097, 5217238, queries),
        ("inline.denseIteration", 64, 2064384, iteration),
        ("inline.iteration", 64, 127008, iteration),
        ("heap.iteration", 4097, 6589001, iteration),
        ("inline.algebra", 64, 1088, algebra),
        ("heap.algebra", 4097, 1024, algebra),
        ("inline.mutation", 64, 2016, mutation),
        ("heap.mutation", 4097, 2048, mutation),
    ];
    for (name, width, expected, kernel) in kernels {
        let input = if name == "inline.denseIteration" {
            &dense
        } else if width == 64 {
            &inline
        } else {
            &heap
        };
        let checksum = kernel(black_box(input), black_box(width));
        assert_eq!(
            checksum, expected,
            "dynamic bitset benchmark checksum mismatch"
        );
        let mut samples = Vec::with_capacity(1_000_000);
        let run_start = Instant::now();
        while samples.len() < 1_000_000 && run_start.elapsed() < Duration::from_secs(3) {
            let start = Instant::now();
            black_box(kernel(black_box(input), black_box(width)));
            samples.push(start.elapsed());
        }
        samples.sort_unstable();
        let median = samples[samples.len().div_ceil(2) - 1];
        println!(
            "dynbitset.{name}: p50_ns={} samples={} checksum={checksum} allocations=not_instrumented",
            median.as_nanos(),
            samples.len()
        );
    }
}
