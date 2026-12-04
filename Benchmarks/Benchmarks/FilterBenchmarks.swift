// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by RustReference/benches/filter.rs. 1,024 packets per batch.
import BART
import Benchmark
import Compatibility
import PacketFilter

private func address(
	_ id: Int,
	miss: Bool = false
) -> IPAddress {
	if id.isMultiple(of: 2) { return .v4([miss ? 11 : 10, 0, UInt8(id), 1]) }
	return .v6([miss ? 0x30 : 0x20, 1, 0x0d, 0xb8, 0, UInt8(id), 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
}

private func rules(_ count: Int) -> Ruleset {
	(0..<count).map { id in
		let ip = address(id)
		return Rule(
			src: SrcMatch(pfxs: [IPPrefix(ip, length: ip.isIPv4 ? 24 : 64)], caps: ["cap-\(id)"]),
			protos: [.tcp, .udp],
			dst: [
				DstMatch(
					ports: PortRange(first: 80, last: 443),
					ips: [
						IPPrefix(.v4([0, 0, 0, 0]), length: 0),
						IPPrefix(.v6(InlineArray(repeating: 0)), length: 0),
					]
				)
			]
		)
	}
}

private func packets(_ count: Int) -> UniqueArray<PacketInfo> {
	var result = UniqueArray<PacketInfo>()
	for i in 0..<1024 {
		let src = address(i % count, miss: i % 4 == 0)
		result.append(
			PacketInfo(
				src: src,
				dst: address((i + 1) % count),
				ipProto: i % 8 == 2 ? .icmp : .tcp,
				port: i % 8 == 3 ? 79 : 80
			)
		)
	}
	return result
}

private let rules32 = rules(32)
private let rules160 = rules(160)
private let packets32 = packets(32)
private let packets160 = packets(160)
private let cap = ["cap-0"]

private func makeMap(_ rules: Ruleset) -> MapFilter {
	var f = MapFilter()
	f.insert("base", rules: rules)
	return f
}

private func makeBart(_ rules: Ruleset) -> BartFilter {
	var f = BartFilter()
	f.insert("base", rules: rules)
	return f
}

private let map32 = makeMap(rules32)
private let map160 = makeMap(rules160)
private let bart32 = makeBart(rules32)
private let bart160 = makeBart(rules160)

@inline(never)
private func evaluate<F: Filter & ~Copyable>(
	_ filter: borrowing F,
	_ packets: Span<PacketInfo>
) -> Int {
	var count = 0
	for i in packets.indices {
		if filter.matches(packets[i], caps: i % 4 == 1 ? cap.span : Span()) { count += 1 }
	}
	return count
}

@inline(never)
private func updateMap() -> Int {
	var filter = makeMap(rules32)
	filter.insert("base", rules: rules32)
	filter.remove("base")
	filter.insert("next", rules: rules32)
	let result = evaluate(filter, packets32.span)
	filter.clear()
	return result
}

@inline(never)
private func updateBart() -> Int {
	var filter = makeBart(rules32)
	filter.insert("base", rules: rules32)
	filter.remove("base")
	filter.insert("next", rules: rules32)
	let result = evaluate(filter, packets32.span)
	filter.clear()
	return result
}

extension Runner {
	static func registerFilterBenchmarks() {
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
		precondition(evaluate(map32, packets32.span) == 512 && evaluate(bart32, packets32.span) == 512)
		precondition(
			evaluate(map160, packets160.span) == 512 && evaluate(bart160, packets160.span) == 512
		)
		precondition(updateMap() == 512 && updateBart() == 512)
		Benchmark("filter.map32", configuration: configuration) { _ in
			blackHole(evaluate(map32, packets32.span))
		}
		Benchmark("filter.bart32", configuration: configuration) { _ in
			blackHole(evaluate(bart32, packets32.span))
		}
		Benchmark("filter.map160", configuration: configuration) { _ in
			blackHole(evaluate(map160, packets160.span))
		}
		Benchmark("filter.bart160", configuration: configuration) { _ in
			blackHole(evaluate(bart160, packets160.span))
		}
		Benchmark("filter.updateMap32", configuration: configuration) { _ in blackHole(updateMap()) }
		Benchmark("filter.updateBart32", configuration: configuration) { _ in blackHole(updateBart()) }
	}
}
