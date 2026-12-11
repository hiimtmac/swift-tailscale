// Calls the unmodified pinned ts_time library, compiled directly with rustc.
// No Cargo dependency graph changes or registry packages are needed.
#[path = "../RustReference/benches/support/mod.rs"]
mod support;

use std::hint::black_box;
use ts_time::{Duration, Instant, Scheduler, TimeRange};

#[inline(never)]
fn schedule_dispatch(ranges: &[TimeRange], cancel_half: bool) -> usize {
    let mut scheduler = Scheduler::default();
    for (index, &range) in ranges.iter().enumerate() {
        if cancel_half {
            let handle = scheduler.add(range, index);
            if index % 2 == 0 {
                drop(handle);
            } else {
                handle.forget();
            }
        } else {
            scheduler.add_uncancelable(range, index);
        }
    }
    let mut checksum = 0;
    while let Some(next) = scheduler.next_dispatch() {
        checksum += scheduler.dispatch(next).sum::<usize>();
    }
    checksum
}

#[inline(never)]
fn next_deadline(scheduler: &Scheduler<usize>, datum: Instant) -> usize {
    let mut checksum = 0;
    for _ in 0..1024 {
        checksum += scheduler
            .next_dispatch()
            .unwrap()
            .duration_since(datum)
            .as_millis() as usize;
    }
    checksum
}

fn main() {
    let datum = Instant::now();
    let ranges: Vec<_> = (0..256)
        .map(|index| {
            let start = datum + Duration::from_millis((index * 73) % 256);
            TimeRange::new(start, start + Duration::from_millis(3))
        })
        .collect();
    let mut scheduler = Scheduler::default();
    for index in 0..256 {
        let start = datum + Duration::from_millis((index * 73) % 256);
        scheduler.add_uncancelable(
            TimeRange::new(start, start + Duration::from_millis(300)),
            index as usize,
        );
    }
    support::run("runtime.scheduleDispatch256", 32_640, || {
        schedule_dispatch(black_box(&ranges), false)
    });
    support::run("runtime.cancelDispatch256", 16_384, || {
        schedule_dispatch(black_box(&ranges), true)
    });
    support::run("runtime.nextDeadline256", 307_200, || {
        next_deadline(black_box(&scheduler), black_box(datum))
    });
}
