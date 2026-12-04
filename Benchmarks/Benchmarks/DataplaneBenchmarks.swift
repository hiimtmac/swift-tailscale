// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by RustReference/standalone/dataplane_reference.rs.
import BART
import Benchmark
import Compatibility
import Dataplane
import Keys
import PacketFilter
import Transport
import Tunnel

private func dataplanePayload(ipv6: Bool) -> [UInt8] {
	var p = [UInt8](repeating: 0, count: 128)
	p[0] = ipv6 ? 0x60 : 0x45
	p[ipv6 ? 5 : 3] = ipv6 ? 88 : 128
	p[ipv6 ? 6 : 9] = 17
	p[ipv6 ? 8 : 12] = ipv6 ? 0xfd : 100
	p[ipv6 ? 23 : 15] = 1
	p[ipv6 ? 24 : 16] = ipv6 ? 0xfd : 100
	p[ipv6 ? 39 : 19] = 2
	let offset = ipv6 ? 40 : 20
	p[offset + 3] = 80
	p[offset + 5] = ipv6 ? 88 : 108
	return p
}

private struct AssemblyFilter: Filter {
	func matchFor(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> String? {
		packet.port == 80 && packet.ipProto == .udp ? "udp" : nil
	}
}
private typealias Core = DataPlane<ContinuousClock, NodePublicKey, AssemblyFilter>

private func own(_ payload: Span<UInt8>) -> UniqueArray<Packet> {
	var result = UniqueArray<Packet>()
	result.append(Packet(payload))
	return result
}

private func flatten(_ input: consuming PacketBatches<UnderlayDestination<NodePublicKey>>) -> UniqueArray<Packet> {
	var batches = input.takeBatches()
	var result = UniqueArray<Packet>()
	for index in batches.indices { batches[index].packets.edit { result.append(moving: &$0) } }
	return result
}

@inline(never)
private func assembled(_ payload: Span<UInt8>) -> Int {
	let ka = NodePrivateKey()
	let kb = NodePrivateKey()
	let pa = ka.publicKey
	let pb = kb.publicKey
	var a = Core(key: ka, clock: ContinuousClock(), filter: AssemblyFilter())
	var b = Core(key: kb, clock: ContinuousClock(), filter: AssemblyFilter())
	a.wireguard.upsertPeer(PeerConfig(id: Tunnel::PeerID(1), key: pb, psk: .init(repeating: 0)))
	b.wireguard.upsertPeer(PeerConfig(id: Tunnel::PeerID(1), key: pa, psk: .init(repeating: 0)))
	var out = Table<OutboundOverlayRouter.Action>()
	out.insert(IPPrefix(.v4([0, 0, 0, 0]), length: 0), .wireguard(Transport::PeerID(1)))
	a.outboundOverlay.replaceRoutes(out)
	let toB = UnderlayDestination(transport: UnderlayTransportID(7), endpoint: pb)
	let toA = UnderlayDestination(transport: UnderlayTransportID(7), endpoint: pa)
	a.outboundUnderlay.routes[Transport::PeerID(1)] = toB
	b.outboundUnderlay.routes[Transport::PeerID(1)] = toA
	var incoming = Table<InboundOverlayRouter.Action>()
	incoming.insert(IPPrefix(.v4([0, 0, 0, 0]), length: 0), .toOverlay(OverlayTransportID(4)))
	b.inboundOverlay.replaceRoutes(incoming)
	b.sourceOwners.insert(IPPrefix(.v4([100, 0, 0, 1]), length: 32), Transport::PeerID(1))
	var sent = a.processOutbound(own(payload), unixTime: .zero)
	var response = b.processInbound(
		flatten(exchange(&sent.toPeers, with: PacketBatches())),
		from: toA,
		unixTime: .zero
	)
	var confirmation = a.processInbound(
		flatten(exchange(&response.toPeers, with: PacketBatches())),
		from: toB,
		unixTime: .zero
	)
	let established = b.processInbound(
		flatten(exchange(&confirmation.toPeers, with: PacketBatches())),
		from: toA,
		unixTime: .zero
	)
	precondition(established.toLocal.batches.count == 1)
	var sum = 0
	for _ in 0..<32 {
		var output = a.processOutbound(own(payload), unixTime: .zero)
		let received = b.processInbound(
			flatten(exchange(&output.toPeers, with: PacketBatches())),
			from: toA,
			unixTime: .zero
		)
		let batches = received.toLocal.batches
		for i in batches.indices {
			for j in batches[i].packets.indices { sum += batches[i].packets[j].count }
		}
	}
	return sum
}

// Scope the span borrow to a parameter, without retaining a temporary array
// for each call. Rust likewise borrows each Vec rather than cloning it.
private func identifyBorrowed(_ bytes: borrowing [UInt8]) -> PacketIdent {
	PacketIdent.identify(bytes.span)
}

@inline(never)
private func classifyBatch(_ inputs: [[UInt8]]) -> Int {
	var total = 0
	for index in 0..<128 {
		switch identifyBorrowed(inputs[index % 4]).type {
		case .wireguard: total += 1
		case .disco: total += 2
		case .stunBinding: total += 3
		case .unknown: break
		}
	}
	return total
}

@inline(never)
private func inspectBatch(_ bytes: Span<UInt8>) -> Int {
	var total = 0
	for _ in 0..<128 {
		let result = PacketInspection.inspect(bytes)!
		total += result.length + Int(result.info.port)
		blackHole(result)
	}
	return total
}

// Swift-only (DP4): Go's flow cache has no Rust counterpart. Each call records 128 new
// flows into a full table, evicting the oldest each time, then admits their replies.
// One flow in both directions, as a bulk UDP transfer sends and receives it.
@inline(never)
private func replyFlowRepeat(_ flows: inout ReplyFlows, _ key: ReplyFlows.Flow) -> Int {
	var hits = 0
	for _ in 0..<128 { flows.record(key) }
	for _ in 0..<128 where flows.admits(key) { hits += 1 }
	return hits
}

// Escaping benchmark closures cannot capture a noncopyable value; box it.
private final class ReplyFlowTable {
	var flows = ReplyFlows()
	var start = 0
}

@inline(never)
private func replyFlowBatch(_ flows: inout ReplyFlows, _ keys: borrowing [ReplyFlows.Flow], start: Int) -> Int {
	var hits = 0
	for index in start..<start + 128 { flows.record(keys[index]) }
	for index in start..<start + 128 where flows.admits(keys[index]) { hits += 1 }
	return hits
}

extension Runner {
	static func registerDataplaneBenchmarks() {
		let config = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		let wg: [UInt8] = [4] + .init(repeating: 0, count: 15)
		let disco: [UInt8] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac] + .init(repeating: 0, count: 56)
		let stun: [UInt8] = [0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42] + .init(repeating: 0, count: 12)
		let inputs = [wg, disco, stun, [UInt8](repeating: 255, count: 8)]
		precondition(classifyBatch(inputs) == 192)
		Benchmark("dataplane.classify128", configuration: config) { _ in
			blackHole(classifyBatch(inputs))
		}
		for ipv6 in [false, true] {
			let payload = dataplanePayload(ipv6: ipv6)
			precondition(inspectBatch(payload.span) == 26624)
			Benchmark(ipv6 ? "dataplane.inspect6x128" : "dataplane.inspect4x128", configuration: config) {
				_ in
				blackHole(inspectBatch(payload.span))
			}
		}
		let keys = (0..<1024).map {
			ReplyFlows.Flow(
				source: .v4([100, 64, UInt8($0 >> 8), UInt8(truncatingIfNeeded: $0)]),
				sourcePort: 53,
				destination: .v4([100, 64, 0, 1]),
				destinationPort: UInt16(40000 + $0)
			)
		}
		let table = ReplyFlowTable()
		for key in keys[512...] { table.flows.record(key) }
		precondition(replyFlowBatch(&table.flows, keys, start: 0) == 128)
		Benchmark("dataplane.replyFlows128", configuration: config) { _ in
			// Cycle through 1,024 flows so every recorded flow is new to the 512-flow table.
			table.start = (table.start + 128) % 1024
			blackHole(replyFlowBatch(&table.flows, keys, start: table.start))
		}
		let repeated = ReplyFlowTable()
		for key in keys[512...] { repeated.flows.record(key) }
		precondition(replyFlowRepeat(&repeated.flows, keys[0]) == 128)
		Benchmark("dataplane.replyFlowRepeat128", configuration: config) { _ in
			blackHole(replyFlowRepeat(&repeated.flows, keys[0]))
		}
		let payload = dataplanePayload(ipv6: false)
		precondition(assembled(payload.span) == 4096)
		Benchmark("dataplane.assembled32", configuration: config) { _ in
			blackHole(assembled(payload.span))
		}
	}
}
