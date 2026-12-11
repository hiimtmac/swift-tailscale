// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by RustReference/benches/bart_table.rs. Each batch has 1,024 queries
// or 1,024 insertions plus replacement and destruction of the complete tree.

import BART
import Benchmark
import Bits
import Compatibility

private struct RouteInput: Sendable {
	let stored: IPPrefix
	let query: IPAddress
	let exact: IPPrefix
	let host: IPPrefix
}

private func inputs(ipv4: Bool) -> UniqueArray<RouteInput> {
	var result = UniqueArray<RouteInput>()
	for i in 0..<1024 {
		let a = UInt8(i / 256)
		let b = UInt8(truncatingIfNeeded: i)
		let address: IPAddress
		let query: IPAddress
		if ipv4 {
			address = .v4([10, a, b, 0])
			query = .v4([i % 4 == 0 ? 11 : 10, i % 4 == 1 ? 4 : a, b, 123])
		} else {
			address = .v6([0x20, 1, 0x0d, 0xb8, a, b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
			query = .v6([
				i % 4 == 0 ? 0x30 : 0x20, 1, 0x0d, 0xb8, i % 4 == 1 ? 4 : a, b,
				0, 0, 0, 0, 0, 0, 0, 0, 0, 123,
			])
		}
		let length: UInt8 = ipv4 ? 24 : 64
		result.append(
			RouteInput(
				stored: IPPrefix(address, length: length),
				query: query,
				exact: IPPrefix(query, length: length).truncated,
				host: IPPrefix(query, length: ipv4 ? 32 : 128)
			)
		)
	}
	return result
}

private let inputs4 = inputs(ipv4: true)
private let inputs6 = inputs(ipv4: false)

private func makeTable(_ inputs: Span<RouteInput>) -> Table<Int> {
	var table = Table<Int>()
	table.insert(
		IPPrefix(inputs[0].stored.address, length: inputs[0].stored.address.isIPv4 ? 8 : 32),
		1
	)
	for i in inputs.indices { table.insert(inputs[i].stored, i + 2) }
	return table
}

private let table4 = makeTable(inputs4.span)
private let table6 = makeTable(inputs6.span)

@inline(never)
private func lookupBatch(
	_ inputs: Span<RouteInput>,
	_ table: borrowing Table<Int>
) -> Int {
	var total = 0
	#if APPLE_26_SUBSTITUTES
		for inputPosition in inputs.indices {
			let input = inputs[inputPosition]
			total += table.lookup(input.query) ?? 0
		}
	#else
		for input in inputs { total += table.lookup(input.query) ?? 0 }
	#endif
	return total
}

@inline(never)
private func containsBatch(
	_ inputs: Span<RouteInput>,
	_ table: borrowing Table<Int>
) -> Int {
	var total = 0
	#if APPLE_26_SUBSTITUTES
		for inputPosition in inputs.indices {
			let input = inputs[inputPosition]
			total += table.contains(input.query) ? 1 : 0
		}
	#else
		for input in inputs { total += table.contains(input.query) ? 1 : 0 }
	#endif
	return total
}

@inline(never)
private func exactBatch(
	_ inputs: Span<RouteInput>,
	_ table: borrowing Table<Int>
) -> Int {
	var total = 0
	#if APPLE_26_SUBSTITUTES
		for index in inputs.indices {
			let input = inputs[index]
			total += table.lookupPrefixExact(input.exact) ?? 0
		}
	#else
		for input in inputs { total += table.lookupPrefixExact(input.exact) ?? 0 }
	#endif
	return total
}

@inline(never)
private func prefixBatch(
	_ inputs: Span<RouteInput>,
	_ table: borrowing Table<Int>
) -> Int {
	var total = 0
	#if APPLE_26_SUBSTITUTES
		for inputIndex in inputs.indices {
			let input = inputs[inputIndex]
			if let match = table.lookupPrefixLPM(input.host) {
				total += match.value + Int(match.prefix.length)
			}
		}
	#else
		for input in inputs {
			if let match = table.lookupPrefixLPM(input.host) {
				total += match.value + Int(match.prefix.length)
			}
		}
	#endif
	return total
}

@inline(never)
private func insertBatch(_ inputs: Span<RouteInput>) -> Int {
	var table = makeTable(inputs)
	var total = table.count
	for i in inputs.indices { total += table.insert(inputs[i].stored, i + 2) ?? 0 }
	return total + (table.lookup(inputs[1023].query) ?? 0)
}

private func makeSimple(_ inputs: Span<RouteInput>) -> SimpleTable<Int> {
	var table = SimpleTable<Int>()
	table.insert(
		IPPrefix(inputs[0].stored.address, length: inputs[0].stored.address.isIPv4 ? 8 : 32),
		1
	)
	for i in inputs.indices { table.insert(inputs[i].stored, i + 2) }
	return table
}

private let simple4 = makeSimple(inputs4.span)
private let simple6 = makeSimple(inputs6.span)

@inline(never)
private func removeBatch(_ inputs: Span<RouteInput>) -> Int {
	var table = makeTable(inputs)
	var total = table.count
	#if APPLE_26_SUBSTITUTES
		for index in inputs.indices {
			let input = inputs[index]
			total += table.remove(input.stored) ?? 0
		}
	#else
		for input in inputs { total += table.remove(input.stored) ?? 0 }
	#endif
	return total + table.count
}

@inline(never)
private func modifyBatch(_ inputs: Span<RouteInput>) -> Int {
	var table = makeTable(inputs)
	var total = table.count
	for i in inputs.indices {
		total +=
			table.modify(inputs[i].stored) { entry in
				if var entry = consume entry { entry.value += 1 }
				return .insert(i + 4)
			} ?? 0
	}
	return total + (table.lookup(inputs[1023].query) ?? 0)
}

@inline(never)
private func allBatch(
	_ inputs: Span<RouteInput>,
	_ table: borrowing Table<Int>
) -> Int {
	var total = 0
	#if APPLE_26_SUBSTITUTES
		for inputIndex in inputs.indices {
			let input = inputs[inputIndex]
			table.forEachMatch(input.query) { total += $0 }
		}
	#else
		for input in inputs { table.forEachMatch(input.query) { total += $0 } }
	#endif
	return total
}

@inline(never)
private func walkBatch(_ table: borrowing SimpleTable<Int>) -> Int {
	var total = 0
	table.root.forEachDescendant { path, child in
		total += path.count
		switch child {
		case .path(let box): total += box.value.prefixes.count
		case .leaf(_, let value): total += value
		case .fringe(let value): total += value
		}
	}
	return total
}

private func makeLocalNode(dense: Bool) -> Node<Int> {
	var node = Node<Int>()
	for index in 1...(dense ? 255 : 1) { node.prefixes.insert(UInt8(index), index) }
	return node
}

private let localEmpty = Node<Int>()
private let localSparse = makeLocalNode(dense: false)
private let localDense = makeLocalNode(dense: true)

@inline(never)
private func localMatchesBatch(_ node: borrowing Node<Int>) -> Int {
	var total = 0
	for i in 0..<1024 {
		node.forEachMatchingPrefix(UInt8(truncatingIfNeeded: i * 73)) { _, value in total += value }
	}
	return total
}

extension Runner {
	static func registerBARTTableBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		var denseExpected = 0
		for i in 0..<1024 {
			let octet = i * 73 & 255
			for length in 0...7 { denseExpected += (1 << length) + (octet >> (8 - length)) }
		}
		precondition(localMatchesBatch(localEmpty) == 0)
		precondition(localMatchesBatch(localSparse) == 1024)
		precondition(localMatchesBatch(localDense) == denseExpected)
		Benchmark("bart.table.localEmpty", configuration: configuration) { _ in
			blackHole(localMatchesBatch(localEmpty))
		}
		Benchmark("bart.table.localSparse", configuration: configuration) { _ in
			blackHole(localMatchesBatch(localSparse))
		}
		Benchmark("bart.table.localDense", configuration: configuration) { _ in
			blackHole(localMatchesBatch(localDense))
		}
		let lookupExpected = (0..<1024).reduce(0) { $0 + ($1 % 4 == 0 ? 0 : $1 % 4 == 1 ? 1 : $1 + 2) }
		let exactExpected = lookupExpected - 256
		let insertExpected = 1025 + (0..<1024).reduce(0) { $0 + $1 + 2 } + 1025
		precondition(lookupBatch(inputs4.span, table4) == lookupExpected)
		precondition(lookupBatch(inputs6.span, table6) == lookupExpected)
		precondition(containsBatch(inputs4.span, table4) == 768)
		precondition(containsBatch(inputs6.span, table6) == 768)
		precondition(exactBatch(inputs4.span, table4) == exactExpected)
		precondition(exactBatch(inputs6.span, table6) == exactExpected)
		precondition(prefixBatch(inputs4.span, table4) == lookupExpected + 256 * 8 + 512 * 24)
		precondition(prefixBatch(inputs6.span, table6) == lookupExpected + 256 * 32 + 512 * 64)
		precondition(insertBatch(inputs4.span) == insertExpected)
		precondition(insertBatch(inputs6.span) == insertExpected)
		precondition(removeBatch(inputs4.span) == insertExpected - 1024)
		precondition(removeBatch(inputs6.span) == insertExpected - 1024)
		precondition(modifyBatch(inputs4.span) == insertExpected + 1026)
		precondition(modifyBatch(inputs6.span) == insertExpected + 1026)
		precondition(allBatch(inputs4.span, table4) == lookupExpected + 512)
		precondition(allBatch(inputs6.span, table6) == lookupExpected + 512)
		precondition(walkBatch(simple4) == 528906)
		precondition(walkBatch(simple6) == 531999)
		Benchmark("bart.table.remove4", configuration: configuration) { _ in
			blackHole(removeBatch(inputs4.span))
		}
		Benchmark("bart.table.remove6", configuration: configuration) { _ in
			blackHole(removeBatch(inputs6.span))
		}
		Benchmark("bart.table.modify4", configuration: configuration) { _ in
			blackHole(modifyBatch(inputs4.span))
		}
		Benchmark("bart.table.modify6", configuration: configuration) { _ in
			blackHole(modifyBatch(inputs6.span))
		}
		Benchmark("bart.table.all4", configuration: configuration) { _ in
			blackHole(allBatch(inputs4.span, table4))
		}
		Benchmark("bart.table.all6", configuration: configuration) { _ in
			blackHole(allBatch(inputs6.span, table6))
		}
		Benchmark("bart.table.walk4", configuration: configuration) { _ in blackHole(walkBatch(simple4))
		}
		Benchmark("bart.table.walk6", configuration: configuration) { _ in blackHole(walkBatch(simple6))
		}
		Benchmark("bart.table.lookup4", configuration: configuration) { _ in
			blackHole(lookupBatch(inputs4.span, table4))
		}
		Benchmark("bart.table.lookup6", configuration: configuration) { _ in
			blackHole(lookupBatch(inputs6.span, table6))
		}
		Benchmark("bart.table.contains4", configuration: configuration) { _ in
			blackHole(containsBatch(inputs4.span, table4))
		}
		Benchmark("bart.table.contains6", configuration: configuration) { _ in
			blackHole(containsBatch(inputs6.span, table6))
		}
		Benchmark("bart.table.exact4", configuration: configuration) { _ in
			blackHole(exactBatch(inputs4.span, table4))
		}
		Benchmark("bart.table.exact6", configuration: configuration) { _ in
			blackHole(exactBatch(inputs6.span, table6))
		}
		Benchmark("bart.table.prefix4", configuration: configuration) { _ in
			blackHole(prefixBatch(inputs4.span, table4))
		}
		Benchmark("bart.table.prefix6", configuration: configuration) { _ in
			blackHole(prefixBatch(inputs6.span, table6))
		}
		Benchmark("bart.table.insert4", configuration: configuration) { _ in
			blackHole(insertBatch(inputs4.span))
		}
		Benchmark("bart.table.insert6", configuration: configuration) { _ in
			blackHole(insertBatch(inputs6.span))
		}
	}
}
