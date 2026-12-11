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
