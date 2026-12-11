// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by RustReference/standalone/packet_buffer_reference.rs: 64 x 1500-byte packets.
import Benchmark
import NIOCore
import TunnelIO
private enum PacketBufferWorkload: String, CaseIterable {
	case construct, prepend, prependHeadroom, resize, splitMutate, snapshot
	var checksum: Int {
		switch self {
		case .construct, .snapshot: 110_016
		case .prepend, .prependHeadroom: 110_720
		case .resize: 96_000
		case .splitMutate: 100_224
		}
	}
}

@inline(never)
private func packetBufferBatch(
	_ payload: Span<UInt8>,
	_ workload: PacketBufferWorkload
) -> Int {
	let header: InlineArray<5, UInt8> = [6, 0, 0, 0, 0]
	var total = 0
	for _ in 0..<64 {
		var packet = ByteBufferAllocator().buffer(
			capacity: payload.count + (workload == .prependHeadroom ? 5 : 0)
		)
		if workload == .prependHeadroom { packet.writeRepeatingByte(0, count: 5) }
		packet.writeBytes(payload.bytes)
		switch workload {
		case .construct:
			total += packet.readableBytes + Int(packet.readableBytesUInt8Span[1499])
		case .prepend, .prependHeadroom:
			if workload == .prependHeadroom { packet.moveReaderIndex(forwardBy: 5) }
			packet.prependPacketBytes(header.span.bytes)
			let bytes = packet.readableBytesUInt8Span
			total += bytes.count + Int(bytes[0]) + Int(bytes[bytes.count - 1])
		case .resize:
			packet.resizePacket(to: 750)
			packet.resizePacket(to: 1500)
			total += packet.readableBytes + Int(packet.readableBytesUInt8Span[1499])
		case .splitMutate:
			var prefix = packet.readSlice(length: 64)!
			do {
				var raw = prefix.mutableReadableBytesSpan
				var bytes = MutableSpan<UInt8>(mutating: &raw)
				bytes[0] &+= 1
			}
			do {
				var raw = packet.mutableReadableBytesSpan
				var bytes = MutableSpan<UInt8>(mutating: &raw)
				bytes[0] &+= 1
			}
			total +=
				prefix.readableBytes + packet.readableBytes
				+ Int(prefix.readableBytesUInt8Span[0]) + Int(packet.readableBytesUInt8Span[0])
			blackHole(prefix)
		case .snapshot:
			let retained = packet
			blackHole(retained)
			total += packet.readableBytes + Int(retained.readableBytesUInt8Span[1499])
		}
		blackHole(packet)
	}
	return total
}

extension Runner {
	static func registerPacketBufferBenchmarks() {
		let payload = (0..<1500).map { UInt8(truncatingIfNeeded: $0) }
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for workload in PacketBufferWorkload.allCases {
			precondition(packetBufferBatch(payload.span, workload) == workload.checksum)
			Benchmark("packetBuffer.\(workload.rawValue)64", configuration: configuration) { _ in
				blackHole(packetBufferBatch(payload.span, workload))
			}
		}
	}
}
