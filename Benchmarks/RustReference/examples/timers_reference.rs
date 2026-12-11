// Policy kernel extracted from ts_tunnel v0.6.1 endpoint.rs.
// Excludes endpoint/queue/crypto costs.
#[path = "../benches/support/mod.rs"]
mod support;
use std::hint::black_box;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Keepalive {
    range: Option<(Instant, Instant)>,
    another: bool,
}
impl Keepalive {
    fn received(&mut self) {
        if self.range.is_some() {
            self.another = true;
            return;
        }
        let now = Instant::now();
        self.range = Some((now + Duration::from_secs(9), now + Duration::from_secs(11)));
    }
    fn sent(&mut self) {
        self.range = None;
        if self.another {
            self.received();
            self.another = false;
        }
    }
    fn due(&self) -> bool {
        self.range.is_some_and(|range| Instant::now() >= range.0)
    }
}
fn main() {
    support::run("tunnelTimers.receiveDispatch", 1024, || {
        let mut timer = Keepalive::default();
        let mut count = 0;
        for _ in 0..1024 {
            timer.received();
            timer.received();
            black_box(timer.range);
            timer.sent();
            if timer.range.is_some() {
                count += 1;
            }
        }
        count
    });
    support::run("tunnelTimers.pendingPoll", 1024, || {
        let mut timer = Keepalive::default();
        timer.received();
        let mut count = 0;
        for _ in 0..1024 {
            let due = timer.due();
            black_box(due);
            if !due {
                count += 1;
            }
        }
        count
    });
}
