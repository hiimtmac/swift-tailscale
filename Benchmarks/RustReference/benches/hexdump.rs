// ts_util::fmt, pinned by ../upstream.json.
// Keep aligned with TailscaleBenchmarks/HexdumpBenchmarks.swift.

use std::fmt;
use std::hint::black_box;
use std::time::{Duration, Instant};
use ts_util::fmt::{AsHexExt, HexCase, IterFmt, hex_fmt};

fn inputs(size: usize) -> Vec<Vec<u8>> {
    (0..64)
        .map(|i| (0..size).map(|j| ((i * 17 + j * 31) % 256) as u8).collect())
        .collect()
}

struct Checksum(usize);

impl fmt::Write for Checksum {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.0 += text.bytes().map(usize::from).sum::<usize>();
        Ok(())
    }
}

#[inline(never)]
fn hex_write(inputs: &[Vec<u8>]) -> usize {
    let mut total = Checksum(0);
    for input in inputs {
        hex_fmt(input, HexCase::Lower, &mut total).unwrap();
    }
    total.0
}

#[inline(never)]
fn dump_lines(inputs: &[Vec<u8>]) -> usize {
    inputs
        .iter()
        .flat_map(|input| input.iter().hexdump(HexCase::Lower))
        .flatten()
        .map(|ch| ch as usize)
        .sum()
}

#[inline(never)]
fn dump_string(inputs: &[Vec<u8>]) -> usize {
    inputs
        .iter()
        .map(|input| {
            let text = input.iter().hexdump_string(HexCase::Lower);
            text.bytes().map(usize::from).sum::<usize>()
        })
        .sum()
}

#[inline(never)]
fn iter_fmt(inputs: &[Vec<u8>]) -> usize {
    inputs
        .iter()
        .map(|input| {
            let text = format!("{:x}", IterFmt::delimited(input, ":"));
            text.bytes().map(usize::from).sum::<usize>()
        })
        .sum()
}

type Kernel = fn(&[Vec<u8>]) -> usize;

fn run(name: &str, expected: usize, kernel: Kernel, input: &[Vec<u8>]) {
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
        "hexdump.{name}: p50_ns={} samples={} checksum={checksum} allocations=not_instrumented",
        median.as_nanos(),
        samples.len()
    );
}

fn main() {
    let short = inputs(32);
    let packet = inputs(1280);
    // Independently calculated from Python ASCII formatting, as in Swift.
    let kernels: [(&str, usize, usize, Kernel); 4] = [
        ("hexWrite", 287_232, 11_489_280, hex_write),
        ("dumpLines", 489_892, 19_593_280, dump_lines),
        ("dumpString", 489_892, 19_593_280, dump_string),
        ("iterFmt", 396_160, 15_991_168, iter_fmt),
    ];
    for (name, short_sum, packet_sum, kernel) in kernels {
        run(&format!("short.{name}"), short_sum, kernel, &short);
        run(&format!("packet.{name}"), packet_sum, kernel, &packet);
    }
}
