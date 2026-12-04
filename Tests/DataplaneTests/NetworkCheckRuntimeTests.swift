// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
@testable import DataplaneNative
// Behavioral coverage for ts_runtime::{derp_latency,control_runner,multiderp::uniderp}.
import NIOCore
import Testing
import Transport
@testable import TransportNative

@testable import Control
@testable import Dataplane

@Suite("Network checks and home DERP selection", .timeLimit(.minutes(1)))
struct NetworkCheckRuntimeTests {
	@Test(
		"Measured home and seconds reach control and relay selection; empty results retain relay home"
	)
	func publication() async throws {
		let clock = PeerManualClock()
		var request = MapRequest()
		request.endpoints = try [Endpoint(address: SocketAddressText("127.0.0.1:1234"))]
		let control = ControlLifecycle(request: request)
		let relay = DERPHomeSelection()
		let remote = try SocketAddress(ipAddress: "127.0.0.1", port: 443)
		let runtime = NetworkCheckRuntime(clock: clock, control: control, relay: relay) { _, _ in
			ServerLatency(latency: .milliseconds(12), remote: remote)
		}
		await runtime.update(map: NetworkCheckRuntimeTests.runtimeMap(1))
		let (reports, events) = AsyncStream<[RegionLatency]>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask { try? await runtime.run(onMeasurement: { events.yield($0) }) }
			var iterator = reports.makeAsyncIterator()
			#expect(await iterator.next()?.first?.id == 1)
			#expect(await relay.homeRegion == 1)
			let sent = await control.request
			#expect(sent.endpoints == request.endpoints)
			#expect(sent.hostInfo?.netInfo?.preferredDerp == 1)
			#expect(sent.hostInfo?.netInfo?.derpLatency == ["1-v4": 0.012])
			await runtime.update(map: DerpMap())
			#expect(await iterator.next()?.isEmpty == true)
			#expect(await control.request.hostInfo?.netInfo?.preferredDerp == 0)
			#expect(await control.request.hostInfo?.netInfo?.derpLatency == [:])
			#expect(await relay.homeRegion == 1)
			group.cancelAll()
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test(
		"Network and map changes cancel stale measurements; identical network snapshots are suppressed",
		arguments: [false, true]
	)
	func refresh(replaceMap: Bool) async throws {
		let clock = PeerManualClock()
		let control = ControlLifecycle(request: MapRequest())
		let relay = DERPHomeSelection()
		let probe = RefreshProbe(clock: clock)
		let runtime = NetworkCheckRuntime(clock: clock, control: control, relay: relay) { _, _ in
			await probe.measure()
		}
		await runtime.update(map: NetworkCheckRuntimeTests.runtimeMap(1))
		let (reports, events) = AsyncStream<[RegionLatency]>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask { try? await runtime.run(onMeasurement: { events.yield($0) }) }
			#expect(await clock.waitForSleepers(4))
			let state = NetworkState()
			if replaceMap {
				await runtime.update(map: NetworkCheckRuntimeTests.runtimeMap(3))
			} else {
				await runtime.networkChanged(state)
			}
			var iterator = reports.makeAsyncIterator()
			#expect(await iterator.next()?.first?.latency == .milliseconds(2))
			#expect(await probe.calls == 2)
			if !replaceMap { await runtime.networkChanged(state) }
			#expect(await runtime.revision == 2)
			await runtime.update(map: NetworkCheckRuntimeTests.runtimeMap(2))
			#expect(await iterator.next()?.first?.id == 2)
			#expect(await relay.homeRegion == 2)
			group.cancelAll()
		}
		#expect(await clock.pendingSleepCount == 0)
		#expect(await probe.cancelled == 1)
	}
}

private actor RefreshProbe {
	let clock: PeerManualClock
	var calls = 0
	var cancelled = 0

	init(clock: PeerManualClock) {
		self.clock = clock
	}

	func measure() async -> ServerLatency? {
		calls += 1
		if calls == 1 {
			do { try await clock.sleep(for: .seconds(60)) } catch {
				cancelled += 1
			}
			// Even an uncooperative probe must not publish its stale result.
		}
		return ServerLatency(
			latency: .milliseconds(calls == 1 ? 99 : 2),
			remote: try! SocketAddress(ipAddress: "127.0.0.1", port: 443)
		)
	}
}

extension NetworkCheckRuntimeTests {
	@Test("An identical DERP map is not a change; a different map is (NC3, Go setDERPMap)")
	func identicalMap() async throws {
		let remote = try SocketAddress(ipAddress: "127.0.0.1", port: 443)
		let runtime = NetworkCheckRuntime(
			clock: PeerManualClock(),
			control: ControlLifecycle(request: MapRequest()),
			relay: DERPHomeSelection()
		) { _, _ in ServerLatency(latency: .milliseconds(12), remote: remote) }
		await runtime.update(map: NetworkCheckRuntimeTests.runtimeMap(1))
		#expect(await runtime.revision == 1)
		await runtime.update(map: NetworkCheckRuntimeTests.runtimeMap(1))
		#expect(await runtime.revision == 1)
		await runtime.update(map: NetworkCheckRuntimeTests.runtimeMap(2))
		#expect(await runtime.revision == 2)
	}

	fileprivate static func runtimeMap(_ id: Int) -> DerpMap {
		var map = DerpMap()
		var region = DerpRegion()
		region.id = id
		var server = DerpServer()
		server.hostname = "example.com"
		region.nodes = [server]
		map.regions[id] = region
		return map
	}
}
