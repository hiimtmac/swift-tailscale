// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/icmp.rs; input construction is not timed.

import Benchmark
import Compatibility
import Wire

private func makeICMPInputs(
	version: Int,
	echo: Bool
) -> UniqueArray<UInt8> {
	var bytes = UniqueArray<UInt8>()
	bytes.reserveCapacity(1024 * 64)
	for i in 0..<1024 {
		for j in 0..<64 { bytes.append(UInt8(truncatingIfNeeded: i * 17 + j * 31)) }
		bytes[i * 64 + 1] = echo ? 0 : UInt8(i % 3)
		if echo { bytes[i * 64] = version == 4 ? 8 : 128 }
	}
	return bytes
}

private let icmpInputs = makeICMPInputs(version: 4, echo: false)
private let icmpv4EchoInputs = makeICMPInputs(version: 4, echo: true)
private let icmpv6EchoInputs = makeICMPInputs(version: 6, echo: true)

@inline(never)
private func icmpv4Batch(
	_ input: Span<UInt8>,
	mode: Int
) -> Int {
	var total = 0
	for i in 0..<1024 {
		let start = i * 64
		let timestamp = (input[start] == 13 || input[start] == 14) && input[start + 1] == 0
		let count = mode == 2 ? i % 8 : (timestamp ? 20 : 64)
		do {
			let view = try ICMPv4View(input.extracting(start..<(start + count)))
			total += view.headerLength + view.payload.count
			if mode == 3 {
				guard case .echoRequest(let echo) = view.icmpType else {
					preconditionFailure("Expected echo request")
				}
				total += Int(echo.id) + Int(echo.sequence)
			} else if mode == 1 {
				total += Int(view.type) + Int(view.code) + Int(view.checksum)
				let word = view.bytes5to8
				for j in 0..<4 { total += Int(word[j]) }
			}
		} catch {
			switch error {
			case .truncated(let required, let actual): total += required + actual
			case .timestampLength(_, let actual): total += 20 + actual
			}
		}
		blackHole(total)
	}
	return total
}

@inline(never)
private func icmpv6Batch(
	_ input: Span<UInt8>,
	mode: Int
) -> Int {
	var total = 0
	for i in 0..<1024 {
		let start = i * 64
		let count = mode == 2 ? i % 8 : 64
		do {
			let view = try ICMPv6View(input.extracting(start..<(start + count)))
			total += view.headerLength + view.payload.count
			if mode == 3 {
				guard case .echoRequest(let echo) = view.icmpType else {
					preconditionFailure("Expected echo request")
				}
				total += Int(echo.id) + Int(echo.sequence)
			} else if mode == 1 {
				total += Int(view.type) + Int(view.code) + Int(view.checksum)
				let word = view.bytes5to8
				for j in 0..<4 { total += Int(word[j]) }
			}
		} catch {
			switch error {
			case .truncated(let required, let actual): total += required + actual
			case .tooLong: preconditionFailure("Unexpected oversized message")
			}
		}
		blackHole(total)
	}
	return total
}

extension Runner {
	static func registerICMPBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for (name, mode, expected) in [
			("validate", 0, 65448),
			("fields", 1, 34_273_191),
			("truncated", 2, 11776),
			("echo", 3, 67_173_376),
		] {
			let actual =
				mode == 3
				? icmpv4Batch(icmpv4EchoInputs.span, mode: mode)
				: icmpv4Batch(icmpInputs.span, mode: mode)
			precondition(actual == expected, "ICMPv4 benchmark checksum: \(name) \(actual)")
			Benchmark("icmpv4.\(name)", configuration: configuration) { _ in
				if mode == 3 {
					blackHole(icmpv4Batch(icmpv4EchoInputs.span, mode: mode))
				} else {
					blackHole(icmpv4Batch(icmpInputs.span, mode: mode))
				}
			}
		}
		for (name, mode, expected) in [
			("validate", 0, 65536),
			("fields", 1, 34_273_279),
			("truncated", 2, 11776),
			("echo", 3, 67_173_376),
		] {
			let actual =
				mode == 3
				? icmpv6Batch(icmpv6EchoInputs.span, mode: mode)
				: icmpv6Batch(icmpInputs.span, mode: mode)
			precondition(actual == expected, "ICMPv6 benchmark checksum: \(name) \(actual)")
			Benchmark("icmpv6.\(name)", configuration: configuration) { _ in
				if mode == 3 {
					blackHole(icmpv6Batch(icmpv6EchoInputs.span, mode: mode))
				} else {
					blackHole(icmpv6Batch(icmpInputs.span, mode: mode))
				}
			}
		}
	}
}
