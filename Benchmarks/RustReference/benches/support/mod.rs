use std::hint::black_box;
use std::time::{Duration, Instant};

pub fn run(name: &str, expected: usize, mut kernel: impl FnMut() -> usize) {
    assert_eq!(kernel(), expected);
    // External allocation profiling only. Keep setup and output identical while
    // varying one kernel's repetition count; normal timing is unchanged.
    if let Ok(repetitions) = std::env::var("SWIFT_TAILSCALE_ALLOCATION_REPETITIONS") {
        let repetitions: usize = repetitions
            .parse()
            .expect("invalid allocation repetition count");
        assert!(repetitions <= 10_000);
        let workload = std::env::var("SWIFT_TAILSCALE_ALLOCATION_WORKLOAD")
            .expect("missing allocation workload");
        let control = std::env::var_os("SWIFT_TAILSCALE_ALLOCATION_CONTROL").is_some();
        if workload == name {
            for _ in 0..repetitions {
                black_box(kernel());
                if control {
                    // Positive control: the external profiler must observe one
                    // extra 37-byte allocation for each selected kernel call.
                    black_box(vec![0u8; 37]);
                }
            }
        }
        return;
    }
    let mut samples = Vec::with_capacity(1_000_000);
    let start = Instant::now();
    while samples.len() < 1_000_000 && start.elapsed() < Duration::from_secs(3) {
        let now = Instant::now();
        black_box(kernel());
        samples.push(now.elapsed().as_nanos());
    }
    samples.sort_unstable();
    println!(
        "{name}: p50={} ns samples={} checksum={expected}",
        samples[samples.len().div_ceil(2) - 1],
        samples.len()
    );
}
