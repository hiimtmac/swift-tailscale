// Additional diagnostics; original transport workloads are unchanged.
mod support;
use etherparse::{
    TcpHeaderSlice, UdpHeaderSlice,
    err::tcp::{HeaderError, HeaderSliceError},
};
use std::hint::black_box;

#[inline(never)]
fn udp_batch(inputs: &[u8], mode: usize) -> usize {
    let mut total = 0;
    for (i, bytes) in inputs.as_chunks::<64>().0.iter().enumerate() {
        let count = if mode == 2 { i % 8 } else { 64 };
        match UdpHeaderSlice::from_slice(&bytes[..count]) {
            Ok(v) => {
                total += if mode == 0 {
                    v.slice().len()
                } else {
                    usize::from(v.source_port())
                        + usize::from(v.destination_port())
                        + usize::from(v.length())
                        + usize::from(v.checksum())
                };
            }
            Err(e) => total += e.required_len + e.len,
        }
    }
    total
}

#[inline(never)]
fn tcp_batch(inputs: &[u8], mode: usize) -> usize {
    let mut total = 0;
    for (i, bytes) in inputs.as_chunks::<64>().0.iter().enumerate() {
        let count = if mode == 2 { i % 20 } else { 64 };
        match TcpHeaderSlice::from_slice(&bytes[..count]) {
            Ok(v) => {
                if mode == 0 {
                    total += v.slice().len();
                } else {
                    total += usize::from(v.source_port()) + usize::from(v.destination_port());
                    total += v.sequence_number() as usize + v.acknowledgment_number() as usize;
                    total += usize::from(v.data_offset())
                        + usize::from(v.ns())
                        + usize::from(v.fin())
                        + usize::from(v.syn())
                        + usize::from(v.rst())
                        + usize::from(v.psh())
                        + usize::from(v.ack())
                        + usize::from(v.urg())
                        + usize::from(v.ece())
                        + usize::from(v.cwr());
                    total += usize::from(v.window_size())
                        + usize::from(v.checksum())
                        + usize::from(v.urgent_pointer());
                    for b in v.options() {
                        total += usize::from(*b);
                    }
                }
            }
            Err(HeaderSliceError::Len(e)) => total += e.required_len + e.len,
            Err(HeaderSliceError::Content(HeaderError::DataOffsetTooSmall { data_offset })) => {
                total += usize::from(data_offset)
            }
        }
    }
    total
}

#[inline(never)]
fn barrier_batch(count: usize) -> usize {
    let mut total = 0;
    for i in 0..count {
        total += i;
        black_box(total);
    }
    total
}

fn main() {
    let mut inputs: Vec<u8> = (0..1024)
        .flat_map(|i| (0..64).map(move |j| (i * 17 + j * 31) as u8))
        .collect();
    for i in 0..1024 {
        inputs[i * 64 + 12] = ((5 + i % 11) as u8) << 4 | (inputs[i * 64 + 12] & 15);
    }
    support::run("wireDiagnostic.barrier", 523_776, || {
        barrier_batch(black_box(1024))
    });
    support::run("wireDiagnostic.udpFieldsBatched", 134_215_680, || {
        udp_batch(&inputs, black_box(1))
    });
    support::run("wireDiagnostic.tcpFieldsBatched", 4_398_216_902_789, || {
        tcp_batch(&inputs, black_box(1))
    });
}
