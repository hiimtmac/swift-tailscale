// Calls the unmodified reference selected in upstream.json with its default LUT feature.
mod support;
use std::{borrow::Borrow, hint::black_box};
use ts_array256::Array256;
use ts_bart::BaseIndex;
use ts_bitset::Bitset256;

struct Input {
    octet: u8,
    length: u8,
    coverage_index: BaseIndex,
    occupied: Bitset256,
}
fn inputs() -> Vec<Input> {
    (0..1024)
        .map(|i| {
            let mut occupied = Bitset256::EMPTY;
            for bit in 0..256 {
                if (bit * 37 + i * 11) % 17 < i % 17 {
                    occupied.set(bit);
                }
            }
            Input {
                octet: (i * 73) as u8,
                length: (i % 8) as u8,
                coverage_index: BaseIndex::new((i % 255 + 1) as u8),
                occupied,
            }
        })
        .collect()
}
#[inline(never)]
fn base_index_batch(inputs: &[Input]) -> usize {
    let mut total = 0;
    for input in inputs {
        let index = BaseIndex::from_prefix(input.octet, input.length);
        let (octet, length) = index.prefix();
        total += usize::from(index.get())
            + usize::from(octet)
            + usize::from(length)
            + usize::from(*index.range().end());
    }
    total
}
#[inline(never)]
fn lpm_rank_batch(inputs: &[Input]) -> usize {
    let mut total = 0;
    for input in inputs {
        let mask = ts_bart::lpm(BaseIndex::from_pfx_7(input.octet));
        total += match input.occupied.intersection_top(mask.borrow()) {
            Some(index) => index + input.occupied.rank(index),
            None => 256,
        };
    }
    total
}
#[inline(never)]
fn allot_batch(inputs: &[Input]) -> usize {
    let mut total = 0;
    for input in inputs {
        total +=
            (input.occupied & *ts_bart::allot_prefix(input.coverage_index).borrow()).count_ones();
        total +=
            (input.occupied & *ts_bart::allot_fringe(input.coverage_index).borrow()).count_ones();
    }
    total
}
#[inline(never)]
fn packed_prefix_batch(inputs: &[Input], prefixes: &Array256<Vec<usize>>) -> usize {
    let mut total = 0;
    for input in inputs {
        if let Some(index) =
            prefixes.intersection_top(ts_bart::lpm(BaseIndex::from_pfx_7(input.octet)).borrow())
        {
            total += prefixes.get(index).unwrap();
        }
    }
    total
}
fn main() {
    let inputs = inputs();
    let mut prefixes = Array256::<Vec<usize>>::EMPTY;
    for index in 1..=255u8 {
        if index % 3 == 1 {
            prefixes.insert(index, usize::from(index) * 19);
        }
    }
    support::run("bart.baseIndex", 314_688, || {
        base_index_batch(black_box(&inputs))
    });
    support::run("bart.lpmRank", 216_648, || {
        lpm_rank_batch(black_box(&inputs))
    });
    support::run("bart.allot", 5_671, || allot_batch(black_box(&inputs)));
    support::run("bart.packedPrefix", 2_059_144, || {
        packed_prefix_batch(black_box(&inputs), black_box(&prefixes))
    });
}
