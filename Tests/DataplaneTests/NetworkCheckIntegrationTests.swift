// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
@testable import DataplaneNative
import NIOCore
import Testing
import Transport
@testable import TransportNative

@testable import Control
@testable import Dataplane

@Suite("Network-check integration boundaries", .timeLimit(.minutes(1)))
struct NetworkCheckIntegrationTests {
	@Test("Control peer deltas do not refresh DERP; replacements and changed DERP maps do; identical maps do not (NC3)")
	func maps() async {
		let runtime = NetworkCheckRuntime(
			clock: PeerManualClock(),
			control: ControlLifecycle(request: MapRequest()),
			relay: DERPHomeSelection(),
			probe: { _, _ in nil }
		)
		var snapshot = NetmapSnapshot()
		snapshot.derpMap = DerpMap()
		await runtime.apply(
			ControlLifecycleUpdate(response: MapResponse(), snapshot: snapshot, replacesPrevious: true)
		)
		#expect(await runtime.revision == 1)
		await runtime.apply(
			ControlLifecycleUpdate(response: MapResponse(), snapshot: snapshot, replacesPrevious: false)
		)
		#expect(await runtime.revision == 1)
		var region = DerpRegion()
		region.id = 1
		var changed = DerpMap()
		changed.regions[1] = region
		var response = MapResponse()
		response.derpMap = changed
		snapshot.derpMap = changed
		await runtime.apply(
			ControlLifecycleUpdate(response: response, snapshot: snapshot, replacesPrevious: false)
		)
		#expect(await runtime.revision == 2)
		// Go's setDERPMap ignores a map equal to the current one.
		await runtime.apply(
			ControlLifecycleUpdate(response: response, snapshot: snapshot, replacesPrevious: false)
		)
		await runtime.apply(
			ControlLifecycleUpdate(response: MapResponse(), snapshot: snapshot, replacesPrevious: true)
		)
		#expect(await runtime.revision == 2)
	}

	@Test("Relay subscriptions observe home changes and cancel cleanly")
	func relay() async throws {
		let relay = DERPHomeSelection()
		let remote = try SocketAddress(ipAddress: "127.0.0.1", port: 443)
		let (states, received) = AsyncStream<String>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await relay.observe { changes in
					for await id in changes { received.yield(id.map(String.init) ?? "none") }
				}
				received.finish()
			}
			var values = states.makeAsyncIterator()
			#expect(await values.next() == "none")
			await relay.apply([RegionLatency(latency: .milliseconds(5), id: 1, connectedRemote: remote)])
			#expect(await values.next() == "1")
			await relay.apply([])
			await relay.apply([RegionLatency(latency: .milliseconds(5), id: 2, connectedRemote: remote)])
			#expect(await values.next() == "2")
			group.cancelAll()
		}
		#expect(await relay.homeRegion == 2)
	}

	@Test("An injected clock failure joins pending probes")
	func clockFailure() async {
		var map = DerpMap()
		var region = DerpRegion()
		region.nodes = [DerpServer()]
		map.regions[1] = region
		let result = await DERPLatency.measure(map: map, clock: FailingNetworkCheckClock()) { _, _ in
			let (stream, continuation) = AsyncStream<Void>.makeStream()
			defer { continuation.finish() }
			var iterator = stream.makeAsyncIterator()
			_ = await iterator.next()
			return nil
		}
		#expect(result.isEmpty)
	}
}

private struct FailingNetworkCheckClock: Clock {
	enum Failure: Error { case failed }
	var now: ContinuousClock.Instant { ContinuousClock().now }
	var minimumResolution: Duration { .nanoseconds(1) }

	func sleep(
		until deadline: ContinuousClock.Instant,
		tolerance: Duration?
	) throws(Failure) {
		throw .failed
	}
}
