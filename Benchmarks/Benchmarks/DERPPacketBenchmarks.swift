// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched packet ownership/encoding kernels; excludes async scheduling, TLS and sockets.
import Benchmark
import Compatibility
import DERP
import Keys
import NIOCore

private func packetChecksum(_ packet: borrowing ReceivedPacket) -> Int {
	let bytes = packet.payload
	return bytes.count + Int(packet.source.bytes[0]) + Int(bytes[0]) + Int(bytes[bytes.count - 1])
}

@inline(never)
private func receivePackets(
	_ input: borrowing ByteBuffer,
	retained: Bool
) -> Int {
	var source = ByteBuffer()
	source.writeBytes(input.readableBytesSpan)
	var packets = UniqueArray<ReceivedPacket>()
	var total = 0
	for _ in 0..<128 {
		let frame = try! Codec.decode(from: &source)!
		guard case .packet(let packet) = PacketCodec.receive(frame) else { preconditionFailure() }
		if retained { packets.append(packet) } else { total += packetChecksum(packet) }
		blackHole(total)
	}
	source.clear()
	source.writeRepeatingByte(0xff, count: 64)
	for i in packets.indices { total += packetChecksum(packets[i]) }
	return total
}

@inline(never)
private func sendPackets(
	_ payload: borrowing ByteBuffer,
	key: NodePublicKey
) -> Int {
	var total = 0
	for _ in 0..<128 {
		// A fresh owned buffer per send, matching PacketSender's serialization boundary.
		var output = ByteBuffer()
		try! PacketCodec.encode(to: key, payload: payload.readableBytesSpan, into: &output)
		let bytes = output.readableBytesUInt8Span
		total += bytes.count + Int(bytes[5]) + Int(bytes[37]) + Int(bytes[bytes.count - 1])
		blackHole(output)
	}
	return total
}

extension Runner {
	static func registerDERPPacketBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		let key = NodePublicKey(bytes: InlineArray(repeating: 9))
		for length in [64, 1420] {
			let payload = ByteBuffer(bytes: (0..<length).map { UInt8(truncatingIfNeeded: $0 * 31 + 7) })
			var input = ByteBuffer()
			for _ in 0..<128 {
				try! Codec.encode(
					type: .recvPacket,
					body: key.bytes.bytes,
					extraPayload: payload.readableBytesSpan,
					to: &input
				)
			}
			let expected = 128 * (length + 9 + 7 + Int(UInt8(truncatingIfNeeded: (length - 1) * 31 + 7)))
			for retained in [false, true] {
				let mode = retained ? "retain" : "receive"
				precondition(receivePackets(input, retained: retained) == expected)
				Benchmark("derpPacket.\(mode)\(length)", configuration: configuration) { _ in
					blackHole(receivePackets(input, retained: retained))
				}
			}
			precondition(sendPackets(payload, key: key) == expected + 128 * 37)
			Benchmark("derpPacket.send\(length)", configuration: configuration) { _ in
				blackHole(sendPackets(payload, key: key))
			}
		}
	}
}
