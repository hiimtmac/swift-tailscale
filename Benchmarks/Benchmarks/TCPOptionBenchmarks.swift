// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched inputs, traversal, checksums and barriers: RustReference/benches/tcp_options.rs.
import Benchmark
import Compatibility
import Wire

private func tcpOptionInputs(mode: Int) -> UniqueArray<UInt8> {
	var result = UniqueArray<UInt8>()
	result.reserveCapacity(1024 * 60)
	for i in 0..<1024 {
		var packet = InlineArray<60, UInt8>(repeating: 0)
		packet[12] = 0xf0
		if mode == 0 {
			let options: InlineArray<20, UInt8> = [
				2, 4, UInt8(i >> 8), UInt8(truncatingIfNeeded: i), 1, 3, 3, UInt8(i % 15),
				4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2,
			]
			for j in 0..<20 { packet[20 + j] = options[j] }
		} else if mode == 1 {
			let length = 10 + 8 * (i % 4)
			packet[20] = 5
			packet[21] = UInt8(length)
			for j in 2..<length { packet[20 + j] = UInt8(truncatingIfNeeded: i * 17 + j * 31) }
		} else {
			let kinds: InlineArray<6, UInt8> = [2, 3, 4, 5, 8, 255]
			packet[20] = 1
			packet[21] = kinds[i % 6]
			packet[22] = UInt8(truncatingIfNeeded: i)
		}
		result.append(copying: packet.span)
	}
	return result
}

@inline(never)
private func tcpOptionBatch(_ input: Span<UInt8>) -> Int {
	var total = 0
	for i in 0..<1024 {
		do {
			let header = try TCPHeaderView(input.extracting((i * 60)..<(i * 60 + 60)))
			var iterator = header.optionsIterator()
			do {
				while let option = try iterator.next() {
					switch option {
					case .noop, .selectiveAcknowledgmentPermitted: total += 1
					case .maximumSegmentSize(let size): total += Int(size)
					case .windowScale(let shift): total += Int(shift)
					case .selectiveAcknowledgment(let blocks):
						for index in 0..<blocks.count {
							total += Int(blocks[index].leftEdge) + Int(blocks[index].rightEdge)
						}
					case .timestamp(let value, let echo): total += Int(value) + Int(echo)
					}
				}
			} catch {
				switch error {
				case .unexpectedEnd(let id, let expected, let actual):
					total += Int(id) + Int(expected) + actual
				case .unexpectedSize(let id, let size): total += Int(id) + Int(size)
				case .unknownID(let id): total += Int(id)
				}
			}
		} catch {
			preconditionFailure("Invalid TCP benchmark header")
		}
		blackHole(total)
	}
	return total
}

extension Runner {
	static func registerTCPOptionBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for (mode, name, expected) in [
			(0, "syn", 536_042), (1, "sack", 10_969_313_571_840), (2, "malformed", 156_870),
		] {
			let input = tcpOptionInputs(mode: mode)
			precondition(tcpOptionBatch(input.span) == expected, "TCP option benchmark checksum: \(name)")
			Benchmark("tcp.options.\(name)", configuration: configuration) { _ in
				blackHole(tcpOptionBatch(input.span))
			}
		}
	}
}
