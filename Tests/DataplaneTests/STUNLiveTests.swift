// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Replaces removed ts_netcheck::stun::test::stun_test's live-network role.
import AsyncAlgorithms
import Compatibility
@testable import ControlNative
@testable import DataplaneNative
import Keys
import NIOCore
import PlatformFoundation
import Testing
import Transport
@testable import TransportNative
import TunnelIO

@testable import Control
@testable import Dataplane

@Suite("STUN with pinned Go through UDP NAT translation", .timeLimit(.minutes(1)))
struct STUNLiveTests {
	@Test(
		"ts_netcheck::stun::test::stun_test (selected-reference same-socket replacement)",
		.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_STUN_PORT"] != nil)
	)
	func exchange() async throws {
		let env = ProcessInfo.processInfo.environment
		let port = try #require(env["SWIFT_TAILSCALE_STUN_PORT"].flatMap(Int.init))
		let numeric = try SocketAddressText(#require(env["SWIFT_TAILSCALE_STUN_MAPPED"]))
		let mapped = try SocketAddress(ipAddress: numeric.ip.text, port: Int(numeric.port))
		let clock = ContinuousClock()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(port: port, mapped: mapped, clock: clock) }
			group.addTask {
				try await clock.sleep(for: .seconds(30))
				throw STUNError.io
			}
			_ = try await group.next()
		}
	}

	private func run<C: Clock<Duration>>(
		port: Int,
		mapped: SocketAddress,
		clock: C
	) async throws {
		let socket = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
		let bound = try #require(socket.channel.localAddress?.port)
		let control = ControlLifecycle(request: MapRequest())
		let udp = UnderlayTransportID(1)
		let stun = STUNRuntime(clock: clock, control: control, transport: udp)
		var map = DerpMap.stunMap()
		map.regions[1]!.nodes[0].stunPort = .port(UInt16(port))
		await stun.update(map: map)
		let local = try [
			Endpoint(address: SocketAddressText("127.0.0.1:\(bound)"), type: .local)
		]
		let expected =
			try local + [
				Endpoint(
					address: SocketAddressText(
						ip: IPAddressText(mapped.ipAddress!),
						port: UInt16(mapped.port!)
					),
					type: .stun
				)
			]
		await stun.updateLocalEndpoints(local)
		let runtime = PeerRuntime(
			key: NodeKeyPair().privateKey.clone(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		let outgoing = AsyncChannel<UDPDriver.Datagram>()
		let (reports, measured) = AsyncStream<SocketAddress>.makeStream()
		let (packets, received) = AsyncStream<Int>.makeStream()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await DirectUDP.run(
					socket: socket,
					transport: udp,
					runtime: runtime,
					stun: stun,
					outgoing: outgoing,
					unixTime: { .zero },
					onInbound: { result in
						#expect(Bool(result.stun.packets.isEmpty))
						if !result.disco.packets.isEmpty { received.yield(result.disco.packets.count) }
					},
					onMeasurement: { measured.yield($0) }
				)
			}
			var measurements = reports.makeAsyncIterator()
			#expect(await measurements.next() == mapped)
			#expect(mapped.ipAddress != "127.0.0.1")
			#expect(mapped.port != bound)
			#expect(
				await control.request.endpoints == expected
			)
			// A classified Disco datagram shares this socket and NAT mapping. Crypto
			// behavior is independently exercised by the live Disco exchange.
			let bytes: [UInt8] = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac] + [UInt8](repeating: 0, count: 72)
			try await outgoing.send(
				.init(
					remoteAddress: SocketAddress(ipAddress: "127.0.0.1", port: port),
					data: ByteBuffer(bytes: bytes)
				)
			)
			var deliveries = packets.makeAsyncIterator()
			#expect(await deliveries.next() == 1)
			outgoing.finish()
			_ = try await group.next()
		}
		#expect(await stun.pendingCount == 0)
		#expect(!socket.channel.isActive)
	}
}
