// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import DataplaneNative
import Disco
import Keys
import Synchronization
import Testing
import Transport
import Tunnel

@testable import Control
@testable import Dataplane

@Suite("ts_runtime::path_discoverer structured scheduling", .timeLimit(.minutes(1)))
struct PathDiscoveryTaskTests {
	@Test("Clock failure reports its cause and releases pending discovery work")
	func clockFailure() async throws {
		let runtime = PeerRuntime(
			key: NodePrivateKey(),
			clock: DiscoveryBrokenClock(),
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		let peer = DiscoveryTestPeer()
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer.node()]))
		await runtime.updateDERPTransports([1: discoveryDERP])
		_ = try await runtime.processOutbound(packets([udpPacket()]), unixTime: .zero)
		do throws(PeerRuntimeError) {
			try await runtime.runPathDiscovery(transport: discoveryUDP, send: { _ in })
			Issue.record("Expected injected clock failure")
		} catch {
			if case .clock(let cause) = error {
				#expect(cause is DiscoveryClockError)
			} else {
				Issue.record("Unexpected \(error)")
			}
		}
		#expect(await runtime.pathPeers.isEmpty)
		#expect(await runtime.pendingDiscoProbeCount == 0)
	}

	@Test("Manual clock drives refresh; cancellation joins I/O and withdraws discovery state")
	func refreshAndCancel() async throws {
		let f = try await DiscoveryFixture.make()
		let (packets, sent) = AsyncStream<PathDiscoveryDatagram>.makeStream()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(PeerRuntimeError) {
					try await f.runtime.runPathDiscovery(transport: discoveryUDP, send: { sent.yield($0) })
					Issue.record("Expected cancellation")
				} catch {
					if case .cancelled = error {} else { Issue.record("Unexpected \(error)") }
				}
			}
			var iterator = packets.makeAsyncIterator()
			var first: [PathDiscoveryDatagram] = []
			for _ in 0..<3 { try first.append(#require(await iterator.next())) }
			#expect(await f.clock.waitForSleepers(1))
			do throws(PeerRuntimeError) {
				try await f.runtime.runPathDiscovery(transport: discoveryUDP, send: { _ in })
				Issue.record("Second runner was accepted")
			} catch {
				if case .alreadyStarted = error {} else { Issue.record("Unexpected \(error)") }
			}
			await f.clock.advance(by: .milliseconds(1))
			try await f.reply(#require(first.first { $0.destination.endpoint == .udp(discoveryFast) }))
			await f.clock.advance(by: .milliseconds(4999))
			for _ in 0..<3 { #expect(await iterator.next() != nil) }
			#expect(await f.runtime.underlayRoute(f.peer)?.endpoint == .udp(discoveryFast))
			#expect(await f.clock.waitForSleepers(1))
			group.cancelAll()
		}
		#expect(await f.runtime.pendingDiscoProbeCount == 0)
		#expect(await f.runtime.underlayRoute(f.peer)?.transport == discoveryDERP)
		#expect(await f.clock.pendingSleepCount == 0)
	}

	@Test("Removal or shutdown cancels and joins a suspended sender", arguments: [false, true])
	func removalDuringSend(shutdown: Bool) async throws {
		let f = try await DiscoveryFixture.make()
		let (events, cancelled) = AsyncStream<Void>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(PeerRuntimeError) {
					try await f.runtime.runPathDiscovery(
						transport: discoveryUDP,
						send: { _ in
							do { try await f.clock.sleep(for: .seconds(60)) } catch {
								cancelled.yield(())
							}
						}
					)
				} catch {
					switch error {
					case .cancelled, .stopped: break
					default: Issue.record("Unexpected \(error)")
					}
				}
			}
			#expect(await f.clock.waitForSleepers(2))
			if shutdown {
				await f.runtime.shutdown()
			} else {
				await f.runtime.apply(try! NetmapSnapshot.runtimeSnapshot([]))
			}
			var iterator = events.makeAsyncIterator()
			#expect(await iterator.next() != nil)
			#expect(await f.runtime.pendingDiscoProbeCount == 0)
			#expect(await f.runtime.underlayRoute(f.peer) == nil)
			group.cancelAll()
		}
		#expect(await f.clock.pendingSleepCount == 0)
	}

	@Test("A wakeup during a send finishes the step's probes instead of dropping them")
	func wakeDuringSendKeepsProbes() async throws {
		let f = try await DiscoveryFixture.make()
		let replacement = try [
			Control::Endpoint(
				address: SocketAddressText("192.0.2.4:4444"),
				type: .local
			)
		]
		let (packets, sent) = AsyncStream<PathDiscoveryDatagram>.makeStream()
		let first = Mutex(true)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				try? await f.runtime.runPathDiscovery(
					transport: discoveryUDP,
					send: { packet in
						sent.yield(packet)
						let isFirst = first.withLock { value in
							defer { value = false }
							return value
						}
						guard isFirst else { return }
						// A change arrives while the remaining probes are still queued.
						await f.runtime.updateDiscoveryEndpoints(replacement)
						try? await f.clock.sleep(for: .milliseconds(1))
					}
				)
			}
			var iterator = packets.makeAsyncIterator()
			let cmm = try #require(await iterator.next())
			#expect(cmm.destination.endpoint.isRelay)
			#expect(await f.clock.waitForSleepers(2))
			// Give a cancelling runner ample time to drop the queued probes.
			try await Task.sleep(for: .milliseconds(50))
			await f.clock.advance(by: .milliseconds(1))
			for _ in 0..<2 {
				let probe = try #require(await iterator.next())
				#expect(!probe.destination.endpoint.isRelay)
			}
			group.cancelAll()
		}
	}

	@Test("A local endpoint update during a send wakes the next iteration without losing the update")
	func endpointUpdateDuringSend() async throws {
		let f = try await DiscoveryFixture.make()
		// Keep UInt128-bearing control endpoints in owned array storage across
		// child-task captures; see scripts/runtime/STUNCaptureProbe.swift.
		let replacement = try [
			Control::Endpoint(
				address: SocketAddressText("192.0.2.4:4444"),
				type: .local
			)
		]
		let (packets, sent) = AsyncStream<PathDiscoveryDatagram>.makeStream()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				try? await f.runtime.runPathDiscovery(
					transport: discoveryUDP,
					send: { packet in
						await f.runtime.updateDiscoveryEndpoints(replacement)
						sent.yield(packet)
					}
				)
			}
			var iterator = packets.makeAsyncIterator()
			_ = try #require(await iterator.next())
			#expect(await f.clock.waitForSleepers(1))
			await f.clock.advance(by: .seconds(5))
			// The first generation's cancelled sender may already have handed off
			// another packet. Find the next CMM, whose payload captures the update.
			var found = false
			while let packet = await iterator.next() {
				if packet.destination.endpoint.isRelay {
					let bytes = try await f.remote.plaintext(packet)
					let cmm = try Plaintext(bytes.span).callMeMaybe()
					#expect(cmm[0].port == 4444)
					found = true
					break
				}
			}
			#expect(found)
			group.cancelAll()
		}
		#expect(await f.clock.pendingSleepCount == 0)
	}
}

private enum DiscoveryClockError: Error { case unavailable }
private struct DiscoveryBrokenClock: Clock {
	typealias Instant = DataplaneClock.Instant
	var now: Instant { Instant(offset: .zero) }
	var minimumResolution: Duration { .nanoseconds(1) }

	func sleep(
		until deadline: Instant,
		tolerance: Duration?
	) async throws(DiscoveryClockError) {
		throw .unavailable
	}
}
