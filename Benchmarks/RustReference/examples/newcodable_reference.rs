// The pinned DERP payload types use serde_json; no Rust library enters Swift builds.
#[path = "../benches/support/mod.rs"]
mod support;
use std::hint::black_box;
use ts_derp::frame::{ClientInfoPayload, ServerInfoPayload};

#[inline(never)]
fn decode(input: &[u8]) -> usize {
    let mut total = 0;
    for _ in 0..128 {
        let info: ServerInfoPayload = serde_json::from_slice(input).unwrap();
        total += (info.version
            + info.token_bucket_bytes_per_second.unwrap()
            + info.token_bucket_bytes_burst.unwrap()) as usize;
        black_box(info);
    }
    total
}
#[inline(never)]
fn encode(info: &ClientInfoPayload) -> usize {
    let mut total = 0;
    for _ in 0..128 {
        let output = serde_json::to_vec(info).unwrap();
        total += output.len() + usize::from(output[0]) + usize::from(output[output.len() - 1]);
        black_box(total);
    }
    total
}
#[inline(never)]
fn reject(input: &[u8]) -> usize {
    let mut total = 0;
    for _ in 0..128 {
        match serde_json::from_slice::<ServerInfoPayload>(input) {
            Ok(info) => {
                black_box(info);
            }
            Err(error) => {
                total += 1;
                black_box(error);
            }
        }
    }
    total
}
fn main() {
    let plain =
        br#"{"version":2,"tokenBucketBytesPerSecond":65536,"tokenBucketBytesBurst":131072}"#;
    let unknown = br#"{"future":{"nested":[null,true,"value"]},"version":2,"tokenBucketBytesPerSecond":65536,"tokenBucketBytesBurst":131072}"#;
    for (name, input) in [
        ("decodeInfo", plain.as_slice()),
        ("decodeInfoUnknown", unknown.as_slice()),
    ] {
        support::run(
            &format!("newcodable.{name}"),
            128 * (2 + 65_536 + 131_072),
            || decode(input),
        );
    }
    let info = ClientInfoPayload {
        can_ack_pings: true,
        is_prober: false,
        mesh_key: String::new(),
        version: 2,
    };
    let expected = br#"{"can_ack_pings":true,"is_prober":false,"mesh_key":"","version":2}"#;
    assert_eq!(serde_json::to_vec(&info).unwrap(), expected);
    support::run(
        "newcodable.encodeInfo",
        128 * (expected.len() + 123 + 125),
        || encode(&info),
    );
    support::run("newcodable.rejectInfo", 128, || {
        reject(br#"{"version":"two"}"#)
    });
}
