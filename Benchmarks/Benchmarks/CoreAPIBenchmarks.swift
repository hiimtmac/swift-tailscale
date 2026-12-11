// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Netstack
import Tunnel

/// Isolates the extra owned-array conversion at the public receive boundary.
/// Matched by RustReference/standalone/core_api_buffers.rs; not an I/O benchmark.
enum CoreAPIBenchmarks {
	static func register() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		let payload = [UInt8](repeating: 42, count: 1500)
		precondition(directBatch(payload.span) == 98_688)
		Benchmark("coreAPI.arrayDirect64", configuration: configuration) { _ in
			blackHole(directBatch(payload.span.extracting(..<identity(payload.count))))
		}
		for snapshot in [false, true] {
			precondition(batch(payload.span, snapshot: snapshot) == 98_688)
			Benchmark("coreAPI.\(snapshot ? "arraySnapshot" : "packetControl")64", configuration: configuration) {
				_ in
				blackHole(batch(payload.span.extracting(..<identity(payload.count)), snapshot: snapshot))
			}
		}
	}

	@inline(never)
	private static func directBatch(_ payload: Span<UInt8>) -> Int {
		var result = 0
		for _ in 0..<64 {
			let bytes = Array(copying: payload)
			result += bytes.count + Int(bytes[bytes.count - 1])
			blackHole(bytes)
		}
		return result
	}

	@inline(never)
	private static func batch(
		_ payload: Span<UInt8>,
		snapshot: Bool
	) -> Int {
		var result = 0
		for _ in 0..<64 {
			let packet = Packet(payload)
			if snapshot {
				let bytes = packet.copiedBytes()
				result += bytes.count + Int(bytes[bytes.count - 1])
				blackHole(bytes)
			} else {
				result += packet.count + Int(packet.bytes[packet.count - 1])
			}
			blackHole(observe(packet))
		}
		return result
	}

	@inline(never)
	private static func observe(_ packet: borrowing Packet) -> Int {
		packet.count + Int(packet.bytes[packet.count - 1])
	}
}
