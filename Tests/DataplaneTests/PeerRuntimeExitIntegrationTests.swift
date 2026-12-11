// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Public traffic to an IP literal through a selected exit peer, over real
// WireGuard sessions between two runtimes: the request reaches the exit, and
// its reply from the public address is accepted only from the selected exit
// (RT1) and admitted by Go's UDP reply cache (DP4) without a grant.
import BART
@testable import DataplaneNative
import Keys
import PacketFilter
import Testing
import Transport
import Tunnel

@testable import Control
@testable import Dataplane

@Suite("Peer runtime exit-node egress")
struct PeerRuntimeExitIntegrationTests {
	@Test("A public UDP datagram leaves through the selected exit; its reply is admitted", arguments: [false, true])
	func egress(ipv6: Bool) async throws {
		let clock = DataplaneClock()
		let clientKey = NodePrivateKey()
		let exitKey = NodePrivateKey()
		var client = try Control::Node.peerNode(1)
		var exit = try Control::Node.peerNode(2)
		client.key = clientKey.publicKey
		exit.key = exitKey.publicKey
		client.allowedIps = client.addresses
		exit.allowedIps = try exit.addresses + ["0.0.0.0/0", "::/0"].map(IPPrefixText.init)
		let a = PeerRuntime(
			key: clientKey,
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { _ in 1 },
			routePolicy: PeerRoutePolicy(acceptsSubnetRoutes: false)
		)
		let b = PeerRuntime(key: exitKey, clock: clock, overlay: OverlayTransportID(2), relayEndpoint: { _ in 1 })
		await a.updateDERPTransports([1: UnderlayTransportID(7)])
		await b.updateDERPTransports([1: UnderlayTransportID(7)])
		try await a.apply(NetmapSnapshot.runtimeSnapshot([exit], local: client))
		// The exit accepts internet-bound packets from the client, as an
		// autogroup:internet grant does.
		var exitMap = try NetmapSnapshot.runtimeSnapshot([client], local: exit)
		let internet = try IPPrefixText(ipv6 ? "::/0" : "0.0.0.0/0").prefix
		exitMap.packetFilter.insert(
			"internet",
			rules: [
				Rule(
					src: SrcMatch(pfxs: client.addresses.map(\.prefix)),
					protos: [.udp],
					dst: [DstMatch(ports: PortRange(first: 53, last: 53), ips: [internet])]
				)
			]
		)
		await b.apply(exitMap)
		let local = ipv6 ? client.addresses[1].ip.address : client.addresses[0].ip.address
		let resolver = try IPAddressText(ipv6 ? "2001:db8::53" : "192.0.2.53").address
		let request = Self.udp(from: local, port: 40000, to: resolver, port: 53)
		let reply = Self.udp(from: resolver, port: 53, to: local, port: 40000)
		let origin = UnderlayDestination(transport: UnderlayTransportID(7), endpoint: 1)

		// Not selected: the datagram has no route and nothing is sent.
		var unrouted = try await a.processOutbound(packets([request]), unixTime: .seconds(1))
		#expect(Bool(unrouted.toPeers.batches.isEmpty))
		_ = exchange(&unrouted.toPeers, with: .init())

		await a.updateRoutePolicy(PeerRoutePolicy(acceptsSubnetRoutes: false, exitNodeID: exit.stableId))
		var initiation = try await a.processOutbound(packets([request]), unixTime: .seconds(2))
		var response = try await b.processInbound(
			DataplanePair.flatten(exchange(&initiation.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(3)
		)
		var queued = try await a.processInbound(
			DataplanePair.flatten(exchange(&response.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(4)
		)
		let delivered = try await b.processInbound(
			DataplanePair.flatten(exchange(&queued.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(5)
		)
		#expect(delivered.toLocal.contents() == [OverlayTransportID(2): [request]])

		// The exit's reply from the public address: the client has no grant for
		// it, but the UDP reply cache admits it (DP4).
		var answer = try await b.processOutbound(packets([reply]), unixTime: .seconds(6))
		let received = try await a.processInbound(
			DataplanePair.flatten(exchange(&answer.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(7)
		)
		#expect(received.toLocal.contents() == [OverlayTransportID(1): [reply]])

		// Deselected, the same exit can no longer source the public address.
		await a.updateRoutePolicy(PeerRoutePolicy(acceptsSubnetRoutes: false))
		var late = try await b.processOutbound(packets([reply]), unixTime: .seconds(8))
		let rejected = try await a.processInbound(
			DataplanePair.flatten(exchange(&late.toPeers, with: .init())),
			from: origin,
			unixTime: .seconds(9)
		)
		#expect(Bool(rejected.toLocal.batches.isEmpty))
	}

	/// A UDP datagram with an eight-byte payload and no checksum.
	static func udp(
		from source: IPAddress,
		port sourcePort: UInt16,
		to destination: IPAddress,
		port: UInt16
	) -> [UInt8] {
		let ipv6 = !source.isIPv4
		let header = ipv6 ? 40 : 20
		var bytes = [UInt8](repeating: 0, count: header + 16)
		if ipv6 {
			bytes[0] = 0x60
			bytes[5] = 16
			bytes[6] = 17
			bytes[7] = 64
			for index in 0..<16 {
				bytes[8 + index] = source[index]
				bytes[24 + index] = destination[index]
			}
		} else {
			bytes[0] = 0x45
			bytes[3] = UInt8(bytes.count)
			bytes[8] = 64
			bytes[9] = 17
			for index in 0..<4 {
				bytes[12 + index] = source[index]
				bytes[16 + index] = destination[index]
			}
		}
		bytes[header] = UInt8(sourcePort >> 8)
		bytes[header + 1] = UInt8(truncatingIfNeeded: sourcePort)
		bytes[header + 2] = UInt8(port >> 8)
		bytes[header + 3] = UInt8(truncatingIfNeeded: port)
		bytes[header + 5] = 16
		for index in 8..<16 { bytes[header + index] = UInt8(index) }
		return bytes
	}
}
