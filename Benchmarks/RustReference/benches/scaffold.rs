use std::hint::black_box;
use std::time::{Duration, Instant};

const MAX_DURATION: Duration = Duration::from_secs(3);
const MAX_ITERATIONS: usize = 1_000_000;

// Keep the input and barrier placement aligned with ScaffoldBenchmarks.swift.
// This exercises the harness only; it is not a Tailscale performance measurement.
fn integer_sum() -> u64 {
    let mut sum = 0_u64;
    for value in 0_u64..10_000 {
        sum = sum.wrapping_add(value);
        black_box(sum);
    }
    black_box(sum)
}

fn main() {
    // Match package-benchmark's single warmup and verify the workload before timing.
    assert_eq!(integer_sum(), 49_995_000);

    // Reserve storage before sampling; time only the workload, not sample collection.
    let mut samples = Vec::with_capacity(MAX_ITERATIONS);
    let run_start = Instant::now();
    while samples.len() < MAX_ITERATIONS && run_start.elapsed() < MAX_DURATION {
        let start = Instant::now();
        integer_sum();
        samples.push(start.elapsed());
    }

    assert!(!samples.is_empty(), "no benchmark samples collected");
    samples.sort_unstable();
    // Nearest-rank p50, in nanoseconds per complete 10,000-value workload.
    let median = samples[samples.len().div_ceil(2) - 1];
    println!("benchmark: placeholder.integerSum");
    println!("input: 0..<10000, wrapping u64 sum, barrier after each add and at end");
    println!("warmup: 1; limits: 3 seconds or 1000000 samples");
    println!("samples: {}", samples.len());
    println!("wall_clock_p50_ns: {}", median.as_nanos());
    println!("allocations: not instrumented");
}
