// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by RustReference/examples/derp_reference.rs; input setup is outside timing.
import Benchmark
import Compatibility
import DERP
import NIOCore

private func derpChecksum(_ frame: borrowing RawFrame) -> Int {
	let bytes = frame.body
	return bytes.count + Int(bytes[0]) + Int(bytes[bytes.count - 1])
}

@inline(never)
private func derpDecode(
	_ input: borrowing ByteBuffer,
	retained: Bool
) -> Int {
	// Include receive-buffer construction/copying and result destruction in both languages.
	var source = ByteBuffer()
	source.writeBytes(input.readableBytesSpan)
	var frames = UniqueArray<RawFrame>()
	var total = 0
	for _ in 0..<128 {
		let frame = try! Codec.decode(from: &source)!
		if retained {
			frames.append(frame)
		} else {
			total += derpChecksum(frame)
		}
		blackHole(total)
	}
	source.clear()
	source.writeRepeatingByte(0xff, count: 64)
	for i in frames.indices { total += derpChecksum(frames[i]) }
	return total
}

@inline(never)
private func derpEncode(_ body: RawSpan) -> Int {
	var output = ByteBuffer()
	var total = 0
	for _ in 0..<128 {
		output.clear()
		try! Codec.encode(
			type: .recvPacket,
			body: body.extracting(..<32),
			extraPayload: body.extracting(32...),
			to: &output
		)
		let bytes = output.readableBytesUInt8Span
		total += bytes.count + Int(bytes[5]) + Int(bytes[bytes.count - 1])
		blackHole(output)
	}
	return total
}

extension Runner {
	static func registerDERPBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for length in [64, 1420] {
			let body = ByteBuffer(bytes: (0..<length).map { UInt8(truncatingIfNeeded: $0 * 31 + 7) })
			var input = ByteBuffer()
			for _ in 0..<128 {
				try! Codec.encode(type: .recvPacket, body: body.readableBytesSpan, to: &input)
			}
			let expected = 128 * (length + 7 + Int(UInt8(truncatingIfNeeded: (length - 1) * 31 + 7)))
			for retained in [false, true] {
				let name = retained ? "retain" : "decode"
				precondition(derpDecode(input, retained: retained) == expected)
				Benchmark("derp.\(name)\(length)", configuration: configuration) { _ in
					blackHole(derpDecode(input, retained: retained))
				}
			}
			precondition(derpEncode(body.readableBytesSpan) == expected + 128 * 5)
			Benchmark("derp.encode\(length)", configuration: configuration) { _ in
				blackHole(derpEncode(body.readableBytesSpan))
			}
		}
	}
}
