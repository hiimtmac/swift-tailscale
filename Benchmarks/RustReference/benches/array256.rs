// ts_array256 v0.6.1 workloads.
// Keep aligned with TailscaleBenchmarks/Array256Benchmarks.swift.

use std::hint::black_box;
use std::time::{Duration, Instant};
use ts_array256::Array256;

type SparseArray = Array256<Vec<usize>>;

fn inputs(stride: usize) -> Vec<SparseArray> {
    (0..1024)
        .map(|i| {
            (0..256)
                .step_by(stride)
                .map(|index| (index as u8, index + i))
                .collect()
        })
        .collect()
}

#[inline(never)]
fn lookup(inputs: &[SparseArray]) -> usize {
    inputs
        .iter()
        .enumerate()
        .map(|(i, a)| {
            let index = (i % 256) as u8;
            a.get(index).copied().unwrap_or(0) + usize::from(a.test(index)) + a.len()
        })
        .sum()
}

#[inline(never)]
fn iteration(inputs: &[SparseArray]) -> usize {
    inputs
        .iter()
        .flat_map(|a| a.iter())
        .map(|(i, value)| usize::from(i) + value)
        .sum()
}

#[inline(never)]
fn suffix(inputs: &[SparseArray]) -> usize {
    inputs
        .iter()
        .enumerate()
        .flat_map(|(i, a)| a.iter_after((i % 256) as u8))
        .map(|(i, value)| usize::from(i) + value)
        .sum()
}

#[inline(never)]
fn clone(inputs: &[SparseArray]) -> usize {
    inputs
        .iter()
        .map(|a| {
            let mut copy = a.clone();
            *copy.get_mut(0).unwrap() += 1;
            copy.get(0).copied().unwrap_or(0) + copy.len()
        })
        .sum()
}

#[inline(never)]
fn clone_read(inputs: &[SparseArray]) -> usize {
    inputs
        .iter()
        .map(|a| {
            let copy = a.clone();
            copy.get(0).copied().unwrap_or(0) + copy.len()
        })
        .sum()
}

#[inline(never)]
fn storage_clone(inputs: &[Vec<usize>]) -> usize {
    inputs
        .iter()
        .map(|a| {
            let copy = a.clone();
            copy[0] + copy.len()
        })
        .sum()
}

#[inline(never)]
fn mutation(_: &[SparseArray]) -> usize {
    let mut a = SparseArray::default();
    let mut total = 0;
    for i in 0..1024 {
        let index = ((i * 73) % 256) as u8;
        total += a.insert(index, i).unwrap_or(0);
        total += a.insert(index, i + 1).unwrap_or(0);
        total += a.remove(index.wrapping_add(128)).unwrap_or(0);
        total += a.len();
        if i % 256 == 255 {
            a.clear();
        }
    }
    total
}

type Kernel = fn(&[SparseArray]) -> usize;

fn run<T>(name: &str, expected: usize, kernel: fn(&[T]) -> usize, input: &[T]) {
    let checksum = kernel(black_box(input));
    assert_eq!(checksum, expected, "benchmark checksum mismatch: {name}");
    let mut samples = Vec::with_capacity(1_000_000);
    let start = Instant::now();
    while samples.len() < 1_000_000 && start.elapsed() < Duration::from_secs(3) {
        let sample_start = Instant::now();
        black_box(kernel(black_box(input)));
        samples.push(sample_start.elapsed());
    }
    samples.sort_unstable();
    let median = samples[samples.len().div_ceil(2) - 1];
    println!(
        "array256.{name}: p50_ns={} samples={} checksum={checksum} allocations=not_instrumented",
        median.as_nanos(),
        samples.len()
    );
}

fn main() {
    let sparse = inputs(16);
    let dense = inputs(1);
    let kernels: [(&str, usize, usize, Kernel); 5] = [
        ("lookup", 56_384, 917_504, lookup),
        ("iteration", 12_312_576, 200_933_376, iteration),
        ("suffix", 6_119_680, 105_666_560, suffix),
        ("clone", 541_184, 786_944, clone),
        ("cloneRead", 540_160, 785_920, clone_read),
    ];
    for (name, sparse_sum, dense_sum, kernel) in kernels {
        run(&format!("sparse.{name}"), sparse_sum, kernel, &sparse);
        run(&format!("dense.{name}"), dense_sum, kernel, &dense);
    }
    for (label, arrays, expected) in [("sparse", &sparse, 540_160), ("dense", &dense, 785_920)] {
        let values: Vec<Vec<usize>> = arrays
            .iter()
            .map(|a| a.iter().map(|(_, v)| *v).collect())
            .collect();
        run(
            &format!("{label}.storageClone"),
            expected,
            storage_clone,
            &values,
        );
    }
    run("mutation", 851_968, mutation, &[]);
}
