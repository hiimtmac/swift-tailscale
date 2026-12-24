// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
@testable import ControlNative
@testable import DataplaneNative
import Disco
import Keys
import NIOCore
import Testing
import Transport
@testable import TransportNative
import Tunnel

// ts_runtime::{stunner,direct} at b44db0da contain no original unit tests.

@testable import Control
@testable import Dataplane

@Suite("STUN direct-socket transaction lifecycle", .timeLimit(.minutes(1)))
struct STUNRuntimeTests {
	@Test("Send failure advances to the next server without waiting for its timeout")
	func sendFailure() async throws {
		let clock = PeerManualClock()
		let runtime = STUNRuntime(
			clock: clock,
			control: ControlLifecycle(request: MapRequest()),
			transport: UnderlayTransportID(1)
		)
		await runtime.update(map: DerpMap.stunMap(count: 2))
		let (reports, events) = AsyncStream<SocketAddress>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(
						send: { server, bytes throws(STUNError) in
							if server.port == 3478 { throw .io }
							#expect(server.port == 3479)
							await runtime.receive(stunResponse(request: bytes), transport: UnderlayTransportID(1))
						},
						onMeasurement: { events.yield($0) }
					)
				}
			}
			var iterator = reports.makeAsyncIterator()
			#expect(await iterator.next()?.port == 54321)
			#expect(clock.now.offset == .zero)
			await #expect(throws: STUNError.alreadyStarted) { try await runtime.run(send: { _, _ in }) }
			group.cancelAll()
		}
		#expect(await runtime.pendingCount == 0)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test(
		"Cancellation or map removal joins a suspended send and removes its transaction",
		arguments: [false, true]
	)
	func cancelSend(removeMap: Bool) async {
		let clock = PeerManualClock()
		let runtime = STUNRuntime(
			clock: clock,
			control: ControlLifecycle(request: MapRequest()),
			transport: UnderlayTransportID(1)
		)
		await runtime.update(map: DerpMap.stunMap())
		let (cancellations, cancelled) = AsyncStream<Void>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(send: { _, _ throws(STUNError) in
						do { try await clock.sleep(for: .seconds(60)) } catch {
							cancelled.yield(())
							throw .cancelled
						}
					})
				}
			}
			#expect(await clock.waitForSleepers(2))
			if removeMap {
				await runtime.update(map: DerpMap())
				var iterator = cancellations.makeAsyncIterator()
				#expect(await iterator.next() != nil)
				#expect(await runtime.pendingCount == 0)
			}
			group.cancelAll()
		}
		#expect(await runtime.pendingCount == 0)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("A replaced DNS resolution is cancelled and cannot install stale servers")
	func replaceResolution() async throws {
		let clock = PeerManualClock()
		let runtime = STUNRuntime(
			clock: clock,
			control: ControlLifecycle(request: MapRequest()),
			transport: UnderlayTransportID(1),
			resolve: { _, _ in
				do { try await clock.sleep(for: .seconds(60)) } catch {}
				return try! SocketAddress(ipAddress: "192.0.2.200", port: 9999)
			}
		)
		var map = DerpMap.stunMap()
		map.regions[1]!.nodes[0].ipv4 = .useDNS
		await runtime.update(map: map)
		let (sent, signal) = AsyncStream<SocketAddress>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(send: { server, _ in signal.yield(server) })
				}
			}
			#expect(await clock.waitForSleepers(1))
			await runtime.update(map: DerpMap.stunMap())
			var iterator = sent.makeAsyncIterator()
			#expect(await iterator.next() == (try! SocketAddress(ipAddress: "127.0.0.1", port: 3478)))
			group.cancelAll()
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Mapped IP AND port reach control; refresh retains local endpoints and DERP information")
	func publication() async throws {
		let clock = PeerManualClock()
		let control = ControlLifecycle(request: MapRequest())
		try await control.updateDERP(preferredDERP: 8, latencies: ["8-v4": 0.01])
		let runtime = STUNRuntime(clock: clock, control: control, transport: UnderlayTransportID(1))
		await runtime.update(map: DerpMap.stunMap())
		let local = try [
			Control::Endpoint(address: SocketAddressText("192.168.1.2:40000"), type: .local)
		]
		await runtime.updateLocalEndpoints(local)
		let (endpointReports, endpointEvents) = AsyncStream<[Control::Endpoint]>.makeStream()
		let (reports, events) = AsyncStream<SocketAddress>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(
						send: { _, bytes in
							await runtime.receive(stunResponse(request: bytes), transport: UnderlayTransportID(1))
						},
						onMeasurement: { events.yield($0) },
						onEndpoints: { endpointEvents.yield($0) }
					)
				}
			}
			var iterator = reports.makeAsyncIterator()
			#expect(await iterator.next() == (try! SocketAddress(ipAddress: "203.0.113.7", port: 54321)))
			let first = await control.request
			var publications = endpointReports.makeAsyncIterator()
			#expect(await publications.next() == first.endpoints)
			#expect(
				first.endpoints == local + [
					Control::Endpoint(address: try! SocketAddressText("203.0.113.7:54321"), type: .stun)
				]
			)
			#expect(first.hostInfo?.netInfo?.preferredDerp == 8)
			#expect(first.hostInfo?.netInfo?.derpLatency == ["8-v4": 0.01])
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(20))
			#expect(await iterator.next() == (try! SocketAddress(ipAddress: "203.0.113.7", port: 54321)))
			group.cancelAll()
		}
		#expect(await runtime.pendingCount == 0)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Malformed, missing, wrong-transaction and wrong-transport replies cannot complete a probe")
	func correlation() async throws {
		let clock = PeerManualClock()
		let control = ControlLifecycle(request: MapRequest())
		let runtime = STUNRuntime(clock: clock, control: control, transport: UnderlayTransportID(1))
		await runtime.update(map: DerpMap.stunMap())
		let (sent, signal) = AsyncStream<InlineArray<40, UInt8>>.makeStream()
		let (reports, events) = AsyncStream<SocketAddress>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(
						send: { _, bytes in signal.yield(bytes) },
						onMeasurement: { events.yield($0) }
					)
				}
			}
			var iterator = sent.makeAsyncIterator()
			let request = await iterator.next()!
			await runtime.receive(ByteBuffer(bytes: [0, 1]), transport: UnderlayTransportID(1))
			var missing = (0..<20).map { request[$0] }
			missing[0] = 1
			missing[2] = 0
			missing[3] = 0
			await runtime.receive(ByteBuffer(bytes: missing), transport: UnderlayTransportID(1))
			var wrong = request
			wrong[8] ^= 1
			await runtime.receive(stunResponse(request: wrong), transport: UnderlayTransportID(1))
			await runtime.receive(stunResponse(request: request), transport: UnderlayTransportID(2))
			var relay = ProtocolBatch<DiscoAddress>(
				source: .init(
					transport: UnderlayTransportID(1),
					endpoint: .relay(.init(bytes: .init(repeating: 9)))
				)
			)
			relay.append(
				Tunnel.Packet(stunResponse(request: request).readableBytesUInt8Span),
				geneve: nil
			)
			await runtime.receive(relay)
			#expect(await runtime.pendingCount == 1)
			#expect(await control.request.endpoints.isEmpty)
			var batch = ProtocolBatch<DiscoAddress>(
				source: .init(
					transport: UnderlayTransportID(1),
					endpoint: .udp(.init(address: .v4([192, 0, 2, 9]), port: 50000))
				)
			)
			batch.append(Tunnel.Packet([UInt8(1)].span), geneve: nil)
			batch.append(
				Tunnel.Packet(stunResponse(request: request).readableBytesUInt8Span),
				geneve: nil
			)
			batch.append(
				Tunnel.Packet(stunResponse(request: request).readableBytesUInt8Span),
				geneve: nil
			)
			await runtime.receive(batch)
			var measurements = reports.makeAsyncIterator()
			#expect(await measurements.next()?.port == 54321)
			await runtime.receive(stunResponse(request: request), transport: UnderlayTransportID(1))
			#expect(await runtime.pendingCount == 0)
			group.cancelAll()
		}
	}

	@Test(
		"Three-second timeout advances to the next server; late replies and cancelled work are discarded"
	)
	func timeout() async throws {
		let clock = PeerManualClock()
		let control = ControlLifecycle(request: MapRequest())
		let runtime = STUNRuntime(clock: clock, control: control, transport: UnderlayTransportID(1))
		await runtime.update(map: DerpMap.stunMap(count: 2))
		let (sent, signal) = AsyncStream<(SocketAddress, InlineArray<40, UInt8>)>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(send: { server, bytes in signal.yield((server, bytes)) })
				}
			}
			var iterator = sent.makeAsyncIterator()
			let first = await iterator.next()!
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(3))
			let second = await iterator.next()!
			#expect(first.0 != second.0)
			#expect((0..<40).map { first.1[$0] } != (0..<40).map { second.1[$0] })
			await runtime.receive(stunResponse(request: first.1), transport: UnderlayTransportID(1))
			#expect(await runtime.pendingCount == 1)
			#expect(await control.request.endpoints.isEmpty)
			group.cancelAll()
		}
		#expect(await runtime.pendingCount == 0)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("A failed refresh withdraws the mapping; new local endpoints probe at once")
	func failedRefresh() async throws {
		let clock = PeerManualClock()
		let control = ControlLifecycle(request: MapRequest())
		let runtime = STUNRuntime(clock: clock, control: control, transport: UnderlayTransportID(1))
		await runtime.update(map: DerpMap.stunMap())
		let (sent, signal) = AsyncStream<InlineArray<40, UInt8>>.makeStream()
		let (reports, events) = AsyncStream<SocketAddress>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(
						send: { _, bytes in signal.yield(bytes) },
						onMeasurement: { events.yield($0) }
					)
				}
			}
			var requests = sent.makeAsyncIterator()
			await runtime.receive(
				stunResponse(request: requests.next()!),
				transport: UnderlayTransportID(1)
			)
			var measurements = reports.makeAsyncIterator()
			#expect(await measurements.next()?.port == 54321)
			let first = await control.request.endpoints
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(20))
			let unanswered = await requests.next()!
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(3))
			// The timeout waiter has been removed; this waits for the next refresh.
			#expect(await clock.waitForSleepers(1))
			#expect(await runtime.pendingCount == 0)
			// Go's endpoints follow the latest report: an unanswered round withdraws
			// the mapping instead of advertising a possibly stale address.
			#expect(await control.request.endpoints.isEmpty)
			#expect(!first.isEmpty)
			await runtime.receive(stunResponse(request: unanswered), transport: UnderlayTransportID(1))
			let local = [
				Control::Endpoint(address: try! SocketAddressText("192.168.1.3:40001"), type: .local)
			]
			// New local endpoints mean a new network: probe now, not at the next tick.
			await runtime.updateLocalEndpoints(local)
			await runtime.receive(
				stunResponse(request: requests.next()!),
				transport: UnderlayTransportID(1)
			)
			#expect(await measurements.next()?.port == 54321)
			#expect(await control.request.endpoints == local + first)
			group.cancelAll()
		}
		#expect(await runtime.pendingCount == 0)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("New local endpoints during a probe reject its reply and probe again at once (S2)")
	func endpointChangeDuringProbe() async throws {
		let clock = PeerManualClock()
		let control = ControlLifecycle(request: MapRequest())
		let runtime = STUNRuntime(clock: clock, control: control, transport: UnderlayTransportID(1))
		// Two servers: the obsolete round must not go on to the second one.
		await runtime.update(map: DerpMap.stunMap(count: 2))
		let (sent, signal) = AsyncStream<(Int?, InlineArray<40, UInt8>)>.makeStream()
		let (reports, events) = AsyncStream<SocketAddress>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(
						send: { server, bytes in signal.yield((server.port, bytes)) },
						onMeasurement: { events.yield($0) }
					)
				}
			}
			var requests = sent.makeAsyncIterator()
			let old = await requests.next()!
			#expect(old.0 == 3478)
			let local = [
				Control::Endpoint(address: try! SocketAddressText("192.168.1.3:40001"), type: .local)
			]
			await runtime.updateLocalEndpoints(local)
			await runtime.receive(stunResponse(request: old.1), transport: UnderlayTransportID(1))
			// The clock never advances: neither the timeout nor the next tick helps.
			let fresh = await requests.next()!
			#expect(fresh.0 == 3478)
			#expect((0..<40).map { fresh.1[$0] } != (0..<40).map { old.1[$0] })
			#expect(await runtime.mappedAddress == nil)
			await runtime.receive(stunResponse(request: fresh.1), transport: UnderlayTransportID(1))
			var measurements = reports.makeAsyncIterator()
			#expect(await measurements.next()?.port == 54321)
			#expect(await control.request.endpoints.first == local.first)
			#expect(await control.request.endpoints.count == 2)
			#expect(clock.now.offset == .zero)
			group.cancelAll()
		}
		#expect(await runtime.pendingCount == 0)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test(
		"New local endpoints are never published beside the previous network's address (S2)",
		arguments: [true, false]
	)
	func previousNetworkAddress(hasServers: Bool) async throws {
		let clock = PeerManualClock()
		let control = ControlLifecycle(request: MapRequest())
		let runtime = STUNRuntime(clock: clock, control: control, transport: UnderlayTransportID(1))
		await runtime.update(map: DerpMap.stunMap(count: 2))
		let (sent, signal) = AsyncStream<InlineArray<40, UInt8>>.makeStream()
		let (reports, events) = AsyncStream<[Control::Endpoint]>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(
						send: { _, bytes in signal.yield(bytes) },
						onEndpoints: { events.yield($0) }
					)
				}
			}
			var requests = sent.makeAsyncIterator()
			var publications = reports.makeAsyncIterator()
			await runtime.receive(stunResponse(request: requests.next()!), transport: UnderlayTransportID(1))
			#expect(await publications.next()?.map(\.type) == [.stun])
			#expect(await clock.waitForSleepers(1))
			if !hasServers { await runtime.update(map: DerpMap()) }
			let local = [
				Control::Endpoint(address: try! SocketAddressText("192.168.1.3:40001"), type: .local)
			]
			await runtime.updateLocalEndpoints(local)
			#expect(await runtime.mappedAddress == nil)
			if hasServers {
				// The first of two silent servers: the round is not over.
				_ = await requests.next()
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .seconds(3))
				_ = await requests.next()
			}
			#expect(await publications.next() == local)
			group.cancelAll()
		}
	}

	@Test("A port mapping found during a round of silent servers is published before the round ends")
	func portMappingDuringRound() async throws {
		let clock = PeerManualClock()
		let control = ControlLifecycle(request: MapRequest())
		let runtime = STUNRuntime(clock: clock, control: control, transport: UnderlayTransportID(1))
		await runtime.update(map: DerpMap.stunMap(count: 3))
		let (sent, signal) = AsyncStream<Int?>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(send: { server, _ in signal.yield(server.port) })
				}
			}
			var requests = sent.makeAsyncIterator()
			#expect(await requests.next() == 3478)
			let mapped = try! SocketAddressText("203.0.113.7:4242")
			await runtime.updatePortMapping(mapped, gatewayRevision: 1)
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(3))
			// The second server is asked next, without a restart from the first.
			#expect(await requests.next() == 3479)
			#expect(await control.request.endpoints == [Control::Endpoint(address: mapped, type: .portMapped)])
			group.cancelAll()
		}
	}

	@Test("A port mapping is advertised before STUN, once per address, and withdrawn without a probe")
	func portMapping() async throws {
		let clock = PeerManualClock()
		let control = ControlLifecycle(request: MapRequest())
		let runtime = STUNRuntime(clock: clock, control: control, transport: UnderlayTransportID(1))
		await runtime.update(map: DerpMap.stunMap())
		let mapped = try SocketAddressText("203.0.113.7:4242")
		let reported = try SocketAddressText("203.0.113.7:54321")
		let stun = Control::Endpoint(address: reported, type: .stun)
		// An owned array: see docs/KNOWN-ISSUES.md on capturing endpoints.
		let steps: [(mapping: SocketAddressText?, advertised: [Control::Endpoint])] = [
			(nil, [stun]),
			(mapped, [Control::Endpoint(address: mapped, type: .portMapped), stun]),
			(reported, [Control::Endpoint(address: reported, type: .portMapped)]),
			(nil, [stun]),
		]
		let (sent, signal) = AsyncStream<InlineArray<40, UInt8>>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(send: { _, bytes in signal.yield(bytes) })
				}
			}
			var requests = sent.makeAsyncIterator()
			await runtime.receive(stunResponse(request: requests.next()!), transport: UnderlayTransportID(1))
			for step in steps {
				await runtime.updatePortMapping(step.mapping, gatewayRevision: 1)
				while await control.request.endpoints != step.advertised { await Task.yield() }
			}
			#expect(await runtime.pendingCount == 0)
			group.cancelAll()
		}
	}

	@Test("New local endpoints behind another gateway never appear with the old mapping, even one reported late")
	func portMappingOfPreviousGateway() async throws {
		let control = ControlLifecycle(request: MapRequest())
		let runtime = STUNRuntime(clock: PeerManualClock(), control: control, transport: UnderlayTransportID(1))
		let mapped = Control::Endpoint(address: try SocketAddressText("203.0.113.7:4242"), type: .portMapped)
		let local = try ["192.168.1.2:41641", "192.168.1.3:41641", "10.0.0.2:41641"].map {
			Control::Endpoint(address: try SocketAddressText($0), type: .local)
		}
		let (published, signal) = AsyncStream<[Control::Endpoint]>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(send: { _, _ in }, onEndpoints: { signal.yield($0) })
				}
			}
			var reports = published.makeAsyncIterator()
			await runtime.updateLocalEndpoints([local[0]], gatewayRevision: 1)
			#expect(await reports.next() == [local[0]])
			await runtime.updatePortMapping(mapped.address, gatewayRevision: 1)
			#expect(await reports.next() == [local[0], mapped])
			// The gateway is unchanged, so its mapping stays.
			await runtime.updateLocalEndpoints([local[1]], gatewayRevision: 1)
			#expect(await reports.next() == [local[1], mapped])
			await runtime.updateLocalEndpoints([local[2]], gatewayRevision: 2)
			await runtime.updatePortMapping(mapped.address, gatewayRevision: 1)
			#expect(await reports.next() == [local[2]])
			await runtime.updatePortMapping(mapped.address, gatewayRevision: 2)
			#expect(await reports.next() == [local[2], mapped])
			group.cancelAll()
		}
	}

	@Test("Replacement map clears obsolete transactions and removal leaves no probes")
	func replacement() async throws {
		let clock = PeerManualClock()
		let control = ControlLifecycle(request: MapRequest())
		let runtime = STUNRuntime(clock: clock, control: control, transport: UnderlayTransportID(1))
		await runtime.update(map: DerpMap.stunMap())
		let (sent, signal) = AsyncStream<InlineArray<40, UInt8>>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: STUNError.cancelled) {
					try await runtime.run(send: { _, bytes in signal.yield(bytes) })
				}
			}
			var iterator = sent.makeAsyncIterator()
			let old = await iterator.next()!
			await runtime.update(map: DerpMap())
			await runtime.receive(stunResponse(request: old), transport: UnderlayTransportID(1))
			#expect(await runtime.pendingCount == 0)
			#expect(await control.request.endpoints.isEmpty)
			await runtime.update(map: DerpMap.stunMap())
			let fresh = await iterator.next()!
			#expect((0..<40).map { fresh[$0] } != (0..<40).map { old[$0] })
			group.cancelAll()
		}
	}

	@Test("An identical DERP map neither re-resolves nor re-probes (NC3, Go setDERPMap)")
	func identicalMap() async {
		let runtime = STUNRuntime(
			clock: PeerManualClock(),
			control: ControlLifecycle(request: MapRequest()),
			transport: UnderlayTransportID(1)
		)
		await runtime.update(map: DerpMap.stunMap())
		#expect(await runtime.revision == 1)
		await runtime.update(map: DerpMap.stunMap())
		#expect(await runtime.revision == 1)
		await runtime.update(map: DerpMap.stunMap(count: 2))
		#expect(await runtime.revision == 2)
	}
}

func stunResponse(request: InlineArray<40, UInt8>) -> ByteBuffer {
	var result = ByteBuffer(bytes: [1, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42])
	result.writeBytes(request.span.extracting(8..<20).bytes)
	// Independent test encoding: 203.0.113.7:54321 XOR the STUN cookie.
	result.writeBytes([
		0, 0x20, 0, 8, 0, 1, 0xf5, 0x23, 0xea, 0x12, 0xd5, 0x45,
	])
	return result
}

extension DerpMap {
	static func stunMap(count: Int = 1) -> DerpMap {
		var map = DerpMap()
		var region = DerpRegion()
		region.id = 1
		region.nodes = (0..<count).map {
			var server = DerpServer()
			server.ipv4 = .fixed(try! IPAddressText("127.0.0.1"))
			server.stunPort = .port(UInt16(3478 + $0))
			return server
		}
		map.regions[1] = region
		return map
	}
}
