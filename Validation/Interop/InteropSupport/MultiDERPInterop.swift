// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Two real relay regions. Deterministic keys are public test material only.
import Control
import Dataplane
import DataplaneNative
import Keys
import NIOCore
import NIOSSL
import Transport

enum MultiDERPInterop {
	static func run(
		first: Int,
		second: Int,
		roots: String
	) async throws(ProbeError) {
		do {
			let clock = ContinuousClock()
			try await withThrowingTaskGroup(of: Void.self) { deadline in
				defer { deadline.cancelAll() }
				deadline.addTask {
					try await exchange(first: first, second: second, roots: roots, clock: clock)
				}
				deadline.addTask {
					try await clock.sleep(for: .seconds(60))
					throw ProbeError.timeout
				}
				_ = try await deadline.next()
			}
		} catch {
			throw .failed(String(describing: error))
		}
	}

	static func exchange(
		first: Int,
		second: Int,
		roots: String,
		clock: ContinuousClock
	) async throws(ProbeError) {
		do {
			var map = DerpMap()
			for (id, port) in [(1, first), (2, second)] {
				var region = DerpRegion()
				region.id = id
				var server = DerpServer()
				server.hostname = "localhost"
				server.ipv4 = try .fixed(IPAddressText("127.0.0.1"))
				server.ipv6 = .disabled
				server.derpPort = UInt16(port)
				region.nodes = [server]
				map.regions[id] = region
			}
			let ka = try NodeKeyPair(bytes: .init(repeating: 21))
			let kb = try NodeKeyPair(bytes: .init(repeating: 22))
			let pa = ka.publicKey
			let pb = kb.publicKey
			let ca = NativeDERPConnector(key: ka, trustRoots: .file(roots))
			let cb = NativeDERPConnector(key: kb, trustRoots: .file(roots))
			let a = MultiDERP(clock: clock)
			let b = MultiDERP(clock: clock)
			await a.update(map: map)
			await b.update(map: map)
			await a.selectHome(1)
			await b.selectHome(2)
			let (receivedA, receiveA) = AsyncStream<DERPDatagram>.makeStream()
			let (receivedB, receiveB) = AsyncStream<DERPDatagram>.makeStream()
			let (failures, failed) = AsyncStream<Int>.makeStream()
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					try? await a.run(
						connect: { work throws(MultiDERPError) in try await ca.connect(work) },
						onPacket: { _, packets in for packet in packets { receiveA.yield(packet) } },
						onFailure: { id, _ in failed.yield(id) }
					)
				}
				group.addTask {
					try? await b.run(
						connect: { work throws(MultiDERPError) in try await cb.connect(work) },
						onPacket: { _, packets in for packet in packets { receiveB.yield(packet) } }
					)
				}
				var ra = receivedA.makeAsyncIterator()
				var rb = receivedB.makeAsyncIterator()
				// Self-packets prove server registration before cross-node traffic.
				try await send(a, region: 1, peer: pa, bytes: [1])
				try await check(ra.next(), peer: pa, bytes: [1])
				try await send(b, region: 2, peer: pb, bytes: [2])
				try await check(rb.next(), peer: pb, bytes: [2])
				for length in [0, 1, 64, 1420, 65536] {
					let bytes = (0..<length).map { UInt8(truncatingIfNeeded: $0 * 31) }
					try await send(a, region: 2, peer: pb, bytes: bytes)
					try await check(rb.next(), peer: pa, bytes: bytes)
					try await send(b, region: 1, peer: pa, bytes: bytes)
					try await check(ra.next(), peer: pb, bytes: bytes)
				}
				// Uses the same injected clock as the production idle timers.
				try await clock.sleep(for: .seconds(11))
				guard await a.phase(2) == .dormant, await b.phase(1) == .dormant,
					await a.phase(1) == .connected, await b.phase(2) == .connected
				else { throw ProbeError.failed("home/peer idle lifecycle") }
				try await send(a, region: 2, peer: pb, bytes: [3])
				try await check(rb.next(), peer: pa, bytes: [3])
				print(
					"PASS: two regions exchanged exact 0...65536-byte packets; peer idle cleanup and reopening"
				)

				// Synchronous stdin is a test-driver barrier at this executable's entry
				// scope only. Python controls only its own local derper child processes.
				print("STOP_REGION_1")
				guard readLine() == "stopped" else { throw ProbeError.failed("stop barrier") }
				var failure = failures.makeAsyncIterator()
				guard await failure.next() == 1, await a.phase(1) == .failed else {
					throw ProbeError.failed("home failure exhaustion")
				}
				print("RESTART_REGION_1")
				guard readLine() == "restarted" else { throw ProbeError.failed("restart barrier") }
				// This is the same replacement-map operation exercised through
				// ControlLifecycleUpdate in deterministic integration tests.
				await a.update(map: map, replacement: true)
				try await send(a, region: 1, peer: pa, bytes: [4])
				try await check(ra.next(), peer: pa, bytes: [4])
				try await send(b, region: 1, peer: pa, bytes: [5])
				try await check(ra.next(), peer: pb, bytes: [5])
				print(
					"PASS: home failure exhausted retries; unchanged control replacement restored peer delivery"
				)
			}
			guard await a.transports.isEmpty, await b.transports.isEmpty else {
				throw ProbeError.failed("shutdown transport cleanup")
			}
		} catch {
			throw .failed(String(describing: error))
		}
	}

	static func send(
		_ relay: MultiDERP<ContinuousClock>,
		region: UInt32,
		peer: NodePublicKey,
		bytes: [UInt8]
	) async throws(ProbeError) {
		guard let transport = await relay.transports[region] else {
			throw ProbeError.failed("missing region transport")
		}
		do {
			try await relay.send(
				DERPDatagram(peer: peer, payload: ByteBuffer(bytes: bytes)),
				via: transport
			)
		} catch {
			throw .failed(String(describing: error))
		}
	}

	static func check(
		_ packet: DERPDatagram?,
		peer: NodePublicKey,
		bytes: [UInt8]
	) throws(ProbeError) {
		guard let packet, packet.peer == peer, Array(packet.payload.readableBytesView) == bytes else {
			throw ProbeError.failed("multi-region source/payload mismatch")
		}
	}
}
