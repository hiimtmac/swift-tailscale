// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by RustReference/benches/filter_scale.rs. Setup is outside timing.
import BART
import Benchmark
import Compatibility
import PacketFilter

private func address(
	_ id: Int,
	miss: Bool = false
) -> IPAddress {
	let hi = UInt8(id / 256)
	let lo = UInt8(truncatingIfNeeded: id)
	if id.isMultiple(of: 2) { return .v4([miss ? 11 : 10, hi, lo, 1]) }
	return .v6([miss ? 0x30 : 0x20, 1, 0x0d, 0xb8, hi, lo, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
}

private func prefix(_ ip: IPAddress) -> IPPrefix {
	IPPrefix(ip, length: ip.isIPv4 ? 32 : 128)
}

private func rules(_ count: Int) -> Ruleset {
	(0..<count).map { id in
		let ip = address(id)
		return Rule(
			src: SrcMatch(pfxs: [prefix(ip)], caps: ["cap-\(id)"]),
			protos: [.tcp, .udp],
			dst: [
				DstMatch(
					ports: id.isMultiple(of: 2)
						? PortRange(first: 443, last: 443) : PortRange(first: 1000, last: 1999),
					ips: [IPPrefix(ip, length: ip.isIPv4 ? 8 : 32).truncated]
				),
				DstMatch(ports: PortRange(first: 53, last: 53), ips: [prefix(address(id ^ 1))]),
			]
		)
	}
}

private struct FilterScenario: ~Copyable, Sendable {
	let name: String
	let map: MapFilter
	let bart: BartFilter
	let packets: UniqueArray<PacketInfo>
	let caps: [String]
	let named: Bool
	let expected: Int

	func runMap() -> Int {
		evaluate(map, packets: packets.span, caps: caps.span, named: named)
	}

	func runBart() -> Int {
		evaluate(bart, packets: packets.span, caps: caps.span, named: named)
	}

	init(
		_ name: String,
		count: Int
	) {
		self.name = name
		let rules = rules(count)
		var map = MapFilter()
		var bart = BartFilter()
		for start in stride(from: 0, to: count, by: 64) {
			let name = "set-\(start / 64 + 100)"
			let group = Array(rules[start..<min(start + 64, count)])
			map.insert(name, rules: group)
			bart.insert(name, rules: group)
		}
		let mixed = ["boundary64", "boundary65", "mixed1024", "named1024"].contains(name)
		let capability = name == "capability1024"
		let named = name == "named1024"
		let caps = capability ? ["cap-1023"] : []
		var packets = UniqueArray<PacketInfo>()
		for i in 0..<1024 {
			let id = mixed ? i % count : count - 1
			let packet = PacketInfo(
				src: address(id, miss: (mixed && i % 4 == 0) || capability || name == "sourceMiss1024"),
				dst: address(id),
				ipProto: mixed && i % 4 == 1 ? .icmp : .tcp,
				port: (mixed && i % 4 == 2) || name == "portMiss1024"
					? 79 : id.isMultiple(of: 2) ? 443 : 1500
			)
			// Verify every decision and name, not only the timed aggregate.
			let grant = mixed ? i % 4 == 3 : name == "lateHit1024" || capability
			let expected = grant ? "set-\(id / 64 + 100)" : nil
			precondition(map.matchFor(packet, caps: caps.span) == expected)
			precondition(bart.matchFor(packet, caps: caps.span) == expected)
			packets.append(packet)
		}
		self.map = map
		self.bart = bart
		self.packets = packets
		self.caps = caps
		self.named = named
		self.expected = named ? 256 * 7 : mixed ? 256 : name == "lateHit1024" || capability ? 1024 : 0
	}
}
private let scenarios: UniqueArray<FilterScenario> = {
	var result = UniqueArray<FilterScenario>()
	result.append(FilterScenario("boundary64", count: 64))
	result.append(FilterScenario("boundary65", count: 65))
	for name in [
		"mixed1024", "lateHit1024", "sourceMiss1024", "portMiss1024", "capability1024", "named1024",
	] {
		result.append(FilterScenario(name, count: 1024))
	}
	return result
}()

@inline(never)
private func evaluate<F: Filter & ~Copyable>(
	_ filter: borrowing F,
	packets: Span<PacketInfo>,
	caps: Span<String>,
	named: Bool
) -> Int {
	var total = 0
	if named {
		#if APPLE_26_SUBSTITUTES
			for packetIndex in packets.indices {
				let packet = packets[packetIndex]
				total += filter.matchFor(packet, caps: caps)?.utf8.count ?? 0
			}
		#else
			for packet in packets { total += filter.matchFor(packet, caps: caps)?.utf8.count ?? 0 }
		#endif
	} else {
		#if APPLE_26_SUBSTITUTES
			for index in packets.indices {
				let packet = packets[index]
				total += filter.matches(packet, caps: caps) ? 1 : 0
			}
		#else
			for packet in packets { total += filter.matches(packet, caps: caps) ? 1 : 0 }
		#endif
	}
	return total
}

extension Runner {
	static func registerFilterScaleBenchmarks() {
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
			precondition(scenarios[i].runMap() == scenarios[i].expected)
			precondition(scenarios[i].runBart() == scenarios[i].expected)
			Benchmark("filter.scale.map.\(scenarios[i].name)", configuration: configuration) { _ in
				blackHole(scenarios[i].runMap())
			}
			Benchmark("filter.scale.bart.\(scenarios[i].name)", configuration: configuration) { _ in
				blackHole(scenarios[i].runBart())
			}
		}
	}
}
