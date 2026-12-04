// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by RustReference/benches/bart_scale.rs. 1,024 lookups per batch.
import BART
import Benchmark
import Compatibility

private func address(
	_ id: Int,
	ipv4: Bool,
	miss: Bool
) -> IPAddress {
	let hi = UInt8(id / 256)
	let lo = UInt8(truncatingIfNeeded: id)
	if ipv4 { return .v4([miss ? 11 : 10, hi, lo, 1]) }
	return .v6([miss ? 0x30 : 0x20, 1, 0x0d, 0xb8, hi, lo, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
}

private struct RouteScenario: ~Copyable, Sendable {
	let name: String
	let table: Table<Int>
	let queries: UniqueArray<IPAddress>
	let expected: Int

	func run() -> Int {
		lookup(table, queries: queries.span)
	}

	init(
		count: Int,
		ipv4: Bool
	) {
		name = "host\(count)v\(ipv4 ? 4 : 6)"
		var table = Table<Int>()
		for id in 0..<count {
			table.insert(
				IPPrefix(address(id, ipv4: ipv4, miss: false), length: ipv4 ? 32 : 128),
				id + 1
			)
		}
		var queries = UniqueArray<IPAddress>()
		var expected = 0
		for i in 0..<1024 {
			let id = (i * 4051) % max(1, count)
			queries.append(address(id, ipv4: ipv4, miss: i % 4 == 0))
			expected += count == 0 || i % 4 == 0 ? 0 : id + 1
		}
		self.table = table
		self.queries = queries
		self.expected = expected
	}

	init(chainIPv4 ipv4: Bool) {
		name = "chainv\(ipv4 ? 4 : 6)"
		let bits = ipv4 ? 32 : 128
		let zero: IPAddress = ipv4 ? .v4([0, 0, 0, 0]) : .v6(InlineArray(repeating: 0))
		var table = Table<Int>()
		for length in 0...bits { table.insert(IPPrefix(zero, length: UInt8(length)), length + 1) }
		var queries = UniqueArray<IPAddress>()
		var expected = 0
		for i in 0..<1024 {
			let byte = UInt8(truncatingIfNeeded: i)
			queries.append(
				ipv4 ? .v4([0, 0, 0, byte]) : .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, byte])
			)
			expected += bits + 1 - (8 - byte.leadingZeroBitCount)
		}
		self.table = table
		self.queries = queries
		self.expected = expected
	}
}
private let scenarios: UniqueArray<RouteScenario> = {
	var result = UniqueArray<RouteScenario>()
	for ipv4 in [true, false] {
		for count in [0, 32, 4096] { result.append(RouteScenario(count: count, ipv4: ipv4)) }
		result.append(RouteScenario(chainIPv4: ipv4))
	}
	return result
}()

@inline(never)
private func lookup(
	_ table: borrowing Table<Int>,
	queries: Span<IPAddress>
) -> Int {
	var total = 0
	#if APPLE_26_SUBSTITUTES
		for index in queries.indices {
			let query = queries[index]
			total += table.lookup(query) ?? 0
		}
	#else
		for query in queries { total += table.lookup(query) ?? 0 }
	#endif
	return total
}

extension Runner {
	static func registerBARTScaleBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			timeUnits: .nanoseconds,
			warmupIterations: 10,
			scalingFactor: .one,
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for i in scenarios.indices {
			precondition(
				scenarios[i].run() == scenarios[i].expected
			)
			Benchmark("bart.scale.\(scenarios[i].name)", configuration: configuration) { _ in
				blackHole(scenarios[i].run())
			}
		}
	}
}
