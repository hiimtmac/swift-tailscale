// Compiled against the selected workspace's rlibs; no manifest or registry pin changes.
#[path = "../benches/support/mod.rs"]
mod support;
use std::hint::black_box;

#[inline(never)]
fn decode(bytes: &[u8]) -> usize {
    let value: ts_control_serde::MapResponse<'_> = serde_json::from_slice(bytes).unwrap();
    let count = value.peers_changed.as_ref().map_or(0, Vec::len)
        + value.derp_map.as_ref().map_or(0, |map| map.regions.len());
    black_box(value);
    count
}
fn main() {
    for (name, expected) in [("fixture", 33), ("100", 128), ("1000", 1028)] {
        let bytes = std::fs::read(format!(".build/control-bench/map-{name}.json")).unwrap();
        support::run(&format!("control.map.{name}"), expected, || decode(&bytes));
    }
}
