// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by RustReference/standalone/routing_reference.rs: 128 owned packets.
import BART
import Benchmark
import Compatibility
import Dataplane
import Transport
import Tunnel

private func routingInputs(
	ipv6: Bool,
	spread: Bool
) -> [[UInt8]] {
	(0..<128).map { index in
		var bytes = [UInt8](repeating: UInt8(index), count: 128)
		bytes[0] = ipv6 ? 0x60 : 0x45
		let offset = ipv6 ? 24 : 16
		for i in 0..<(ipv6 ? 16 : 4) { bytes[offset + i] = 0 }
		bytes[offset] = ipv6 ? 0x20 : 10
		bytes[offset + (ipv6 ? 15 : 3)] = UInt8(spread ? index % 16 : 0)
		return bytes
	}
}

private func routingAddress(
	_ slot: Int,
	ipv6: Bool
) -> IPAddress {
	if ipv6 { return .v6([0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, UInt8(slot)]) }
	return .v4([10, 0, 0, UInt8(slot)])
}

private func incomingRouter(ipv6: Bool) -> InboundOverlayRouter {
	var routes = Table<InboundOverlayRouter.Action>()
	for slot in 0..<16 {
		routes.insert(
			IPPrefix(routingAddress(slot, ipv6: ipv6), length: ipv6 ? 128 : 32),
			slot % 4 == 3 ? .drop : .toOverlay(OverlayTransportID(UInt32(slot)))
		)
	}
	var router = InboundOverlayRouter()
	router.replaceRoutes(routes)
	return router
}

private func outgoingRouter(ipv6: Bool) -> OutboundOverlayRouter {
	var routes = Table<OutboundOverlayRouter.Action>()
	for slot in 0..<16 {
		let action: OutboundOverlayRouter.Action
		switch slot % 4 {
		case 3: action = .drop
		case 2: action = .loopback(OverlayTransportID(UInt32(slot)))
		default: action = .wireguard(Transport::PeerID(UInt32(slot)))
		}
		routes.insert(IPPrefix(routingAddress(slot, ipv6: ipv6), length: ipv6 ? 128 : 32), action)
	}
	var router = OutboundOverlayRouter()
	router.replaceRoutes(routes)
	return router
}

private let routing4Same = routingInputs(ipv6: false, spread: false)
private let routing4Spread = routingInputs(ipv6: false, spread: true)
private let routing6Same = routingInputs(ipv6: true, spread: false)
private let routing6Spread = routingInputs(ipv6: true, spread: true)
private let routingInbound4 = incomingRouter(ipv6: false)
private let routingInbound6 = incomingRouter(ipv6: true)
private let routingOutbound4 = outgoingRouter(ipv6: false)
private let routingOutbound6 = outgoingRouter(ipv6: true)
private struct RoutingEndpoint: Hashable, Sendable {
	let address: UInt32
	let port: UInt16
}

private let routingUnderlay: OutboundUnderlayRouter<RoutingEndpoint> = {
	var router = OutboundUnderlayRouter<RoutingEndpoint>()
	for peer in 0..<16 where peer % 4 != 3 {
		router.routes[Transport::PeerID(UInt32(peer))] = UnderlayDestination(
			transport: UnderlayTransportID(UInt32(peer / 2 % 2)),
			endpoint: RoutingEndpoint(address: UInt32(peer / 4), port: 0)
		)
	}
	return router
}()

private func ownedRoutingPackets(_ inputs: [[UInt8]]) -> UniqueArray<Packet> {
	var result = UniqueArray<Packet>(capacity: inputs.count)
	for bytes in inputs { result.append(Packet(bytes.span)) }
	return result
}

private func packetChecksum(_ packet: borrowing Packet) -> Int {
	let bytes = packet.bytes
	return bytes.count + Int(bytes[127])
}

private func batchChecksum(
	_ packets: borrowing UniqueArray<Packet>,
	destination: Int
) -> Int {
	var total = 0
	for i in packets.indices { total += packetChecksum(packets[i]) + destination }
	return total
}

private func overlayChecksum(_ result: borrowing PacketBatches<OverlayTransportID>) -> Int {
	let batches = result.batches
	var total = 0
	for i in batches.indices {
		total += batchChecksum(batches[i].packets, destination: Int(batches[i].destination.rawValue))
	}
	return total
}

@inline(never)
private func inboundBatch(
	_ router: borrowing InboundOverlayRouter,
	_ inputs: [[UInt8]]
) -> Int {
	let result = router.route(ownedRoutingPackets(inputs))
	return overlayChecksum(result)
}

private func outboundChecksum(_ result: borrowing OutboundOverlayRouter.Output) -> Int {
	let batches = result.toWireguard.batches
	var total = overlayChecksum(result.loopback)
	for i in batches.indices {
		total += batchChecksum(batches[i].packets, destination: Int(batches[i].destination.rawValue))
	}
	return total
}

@inline(never)
private func outboundBatch(
	_ router: borrowing OutboundOverlayRouter,
	_ inputs: [[UInt8]]
) -> Int {
	let result = router.route(ownedRoutingPackets(inputs))
	return outboundChecksum(result)
}

private func underlayChecksum(
	_ result: borrowing PacketBatches<UnderlayDestination<RoutingEndpoint>>
) -> Int {
	let batches = result.batches
	var total = 0
	for i in batches.indices {
		let destination = batches[i].destination
		total += batchChecksum(
			batches[i].packets,
			destination: Int(destination.transport.rawValue) + Int(destination.endpoint.address)
		)
	}
	return total
}

@inline(never)
private func underlayBatch() -> Int {
	var batches = UniqueArray<PacketBatch<Transport::PeerID>>(capacity: 16)
	for peer in 0..<16 {
		var packets = UniqueArray<Packet>(capacity: 8)
		for i in 0..<8 {
			let bytes = routing4Spread[peer * 8 + i]
			packets.append(Packet(bytes.span))
		}
		batches.append(PacketBatch(destination: Transport::PeerID(UInt32(peer)), packets: packets))
	}
	let result = routingUnderlay.route(batches)
	return underlayChecksum(result)
}

@inline(never)
private func packetConstructionBatch() -> Int {
	let packets = ownedRoutingPackets(routing4Spread)
	return batchChecksum(packets, destination: 0)
}

extension Runner {
	static func registerRoutingBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		let spread = (0..<128).filter { $0 % 4 != 3 }.reduce(0) { $0 + 128 + $1 + $1 % 16 }
		let same = (0..<128).reduce(0) { $0 + 128 + $1 }
		let underlay = (0..<128).filter { $0 / 8 % 4 != 3 }.reduce(0) {
			$0 + 128 + $1 + $1 / 8 / 2 % 2 + $1 / 8 / 4
		}
		precondition(inboundBatch(routingInbound4, routing4Spread) == spread)
		precondition(inboundBatch(routingInbound6, routing6Spread) == spread)
		precondition(outboundBatch(routingOutbound4, routing4Same) == same)
		precondition(outboundBatch(routingOutbound4, routing4Spread) == spread)
		precondition(outboundBatch(routingOutbound6, routing6Same) == same)
		precondition(outboundBatch(routingOutbound6, routing6Spread) == spread)
		precondition(underlayBatch() == underlay)
		precondition(packetConstructionBatch() == same)
		Benchmark("routing.packetConstruction128", configuration: configuration) { _ in
			blackHole(packetConstructionBatch())
		}
		Benchmark("routing.inbound4.spread128", configuration: configuration) { _ in
			blackHole(inboundBatch(routingInbound4, routing4Spread))
		}
		Benchmark("routing.inbound6.spread128", configuration: configuration) { _ in
			blackHole(inboundBatch(routingInbound6, routing6Spread))
		}
		Benchmark("routing.outbound4.same128", configuration: configuration) { _ in
			blackHole(outboundBatch(routingOutbound4, routing4Same))
		}
		Benchmark("routing.outbound4.spread128", configuration: configuration) { _ in
			blackHole(outboundBatch(routingOutbound4, routing4Spread))
		}
		Benchmark("routing.outbound6.same128", configuration: configuration) { _ in
			blackHole(outboundBatch(routingOutbound6, routing6Same))
		}
		Benchmark("routing.outbound6.spread128", configuration: configuration) { _ in
			blackHole(outboundBatch(routingOutbound6, routing6Spread))
		}
		Benchmark("routing.underlay128", configuration: configuration) { _ in blackHole(underlayBatch())
		}
	}
}
