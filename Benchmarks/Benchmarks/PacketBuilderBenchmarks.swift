// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/packet_builder.rs; 256 packets per batch.
import Benchmark
import Wire

@inline(never)
private func observeBuilderPacket(_ bytes: Span<UInt8>) -> Int {
	var total = bytes.count
	for i in bytes.indices { total += Int(bytes[i]) }
	return total
}

@inline(never)
private func builderBatch(
	kind: String,
	payload: Span<UInt8>
) -> Int {
	withTemporaryAllocation(of: UInt8.self, capacity: 1400) { output in
		var total = 0
		for i: UInt16 in 0..<256 {
			output.removeAll()
			let ip4 = PacketIPHeader.ipv4(
				IPv4Header(source: [13, 14, 15, 16], destination: [17, 18, 19, 20])
			)
			let ip6 = PacketIPHeader.ipv6(
				IPv6Header(source: .init(repeating: 0x11), destination: .init(repeating: 0x22))
			)
			let builder: PacketBuilder
			switch kind {
			case "udp4":
				builder = PacketBuilder(ip: ip4, transport: .udp(sourcePort: i, destinationPort: 443))
			case "tcp6":
				var tcp = TCPHeader(
					sourcePort: i,
					destinationPort: 443,
					sequenceNumber: 0x1234_5678,
					windowSize: 4096
				)
				tcp.ack = true
				tcp.acknowledgmentNumber = 0x8765_4321
				builder = PacketBuilder(ip: ip6, transport: .tcp(tcp))
			case "icmp4":
				builder = PacketBuilder(
					ip: ip4,
					transport: .icmpv4(.echoRequest(.init(id: i, sequence: 7)))
				)
			case "icmp6":
				builder = PacketBuilder(
					ip: ip6,
					transport: .icmpv6(.echoRequest(.init(id: i, sequence: 7)))
				)
			default: builder = PacketBuilder(ip: ip6, transport: .raw(protocolNumber: 200))
			}
			do { try builder.write(payload: payload, to: &output) } catch {
				preconditionFailure("Invalid benchmark packet")
			}
			total += observeBuilderPacket(output.span)
			blackHole(total)
		}
		return total
	}
}

extension Runner {
	static func registerPacketBuilderBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for (kind, count, expected) in [
			("udp4", 32, 1_368_201), ("udp4", 1280, 42_456_351), ("tcp6", 32, 1_625_367),
			("tcp6", 1280, 42_714_765), ("icmp4", 32, 1_328_610), ("icmp6", 1280, 42_528_348),
			("raw6", 1280, 42_419_456),
		] {
			let payload = (0..<count).map { UInt8(truncatingIfNeeded: $0 * 31 + 17) }
			let actual = builderBatch(kind: kind, payload: payload.span)
			// The matching Rust checksum is recorded by the driver and checked here.
			precondition(actual == expected)
			Benchmark("builder.\(kind).\(count)", configuration: configuration) { _ in
				blackHole(builderBatch(kind: kind, payload: payload.span))
			}
		}
	}
}
