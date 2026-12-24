// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Testing
import Tunnel

@testable import Netstack

/// The runner skips connections that would send nothing until their earliest
/// timer. Two identical client/server pairs run the same randomized workload,
/// one skipping and one polling every socket, and must emit the same packets.
@Suite("TCP runner skips quiet connections")
struct TCPQuietSocketTests {
	@Test("Skipping quiet connections changes no packet", arguments: [1, 2, 3, 4] as [UInt64])
	func sameOutput(seed: UInt64) throws {
		var random = SplitMix(state: seed)
		var skipping = try Pair(pollsEverySocket: false)
		var walking = try Pair(pollsEverySocket: true)
		var now = Duration.zero
		var packets = 0
		for _ in 0..<1500 {
			let action = random.next(below: 100)
			switch action {
			case 0..<8:
				let port = UInt16(40000 + random.next(below: 64))
				let a = skipping.connect(port: port)
				let b = walking.connect(port: port)
				#expect(a == b)
			case 8..<40:
				let length = Int(random.next(below: 3000))
				let pick = random.next(below: 1 << 20)
				let side = random.next(below: 2) == 0
				#expect(
					skipping.send(pick: pick, server: side, length: length)
						== walking.send(pick: pick, server: side, length: length)
				)
			case 40..<60:
				let pick = random.next(below: 1 << 20)
				let side = random.next(below: 2) == 0
				#expect(skipping.read(pick: pick, server: side) == walking.read(pick: pick, server: side))
			case 60..<64:
				let pick = random.next(below: 1 << 20)
				let side = random.next(below: 2) == 0
				skipping.close(pick: pick, server: side)
				walking.close(pick: pick, server: side)
			case 64..<66:
				let pick = random.next(below: 1 << 20)
				let side = random.next(below: 2) == 0
				skipping.release(pick: pick, server: side)
				walking.release(pick: pick, server: side)
			case 66:
				// Passes while the server's address is gone reset its connections.
				try skipping.server.setAddresses([])
				try walking.server.setAddresses([])
			case 67..<69:
				try skipping.server.setAddresses([tcpLocal.address])
				try walking.server.setAddresses([tcpLocal.address])
			case 69..<75:
				// Long idle gaps reach keepalives, orphan and liveness timeouts.
				now += .seconds(Int64(random.next(below: 9000)))
			default:
				now += .milliseconds(Int64(random.next(below: 1500)))
			}
			// Each direction's packets are compared, then delivered or dropped
			// identically in both pairs.
			for _ in 0..<4 {
				var moved = 0
				for fromServer in [false, true] {
					var a = fromServer ? skipping.server.pollTCP(now: now) : skipping.client.pollTCP(now: now)
					var b = fromServer ? walking.server.pollTCP(now: now) : walking.client.pollTCP(now: now)
					try #require(Self.bytes(a) == Self.bytes(b), "pass at \(now) differs (seed \(seed))")
					moved += a.count
					packets += a.count
					for index in 0..<a.count {
						let drop = random.next(below: 100) < 10
						let first = Packet.take(from: &a[index])
						let second = Packet.take(from: &b[index])
						if drop { continue }
						let repliesA = skipping.deliver(first, toServer: !fromServer, now: now)
						let repliesB = walking.deliver(second, toServer: !fromServer, now: now)
						try #require(repliesA == repliesB, "replies at \(now) differ (seed \(seed))")
					}
				}
				skipping.accept()
				walking.accept()
				try #require(skipping.client.releasedTCPCount == Self.releasedCount(skipping.client))
				try #require(skipping.server.releasedTCPCount == Self.releasedCount(skipping.server))
				try #require(skipping.client.nextTCPDeadline == Self.fullScan(skipping.client))
				try #require(skipping.server.nextTCPDeadline == Self.fullScan(skipping.server))
				if moved == 0 { break }
			}
		}
		// The workload must have exercised the stacks.
		#expect(packets > 1000, "\(packets) packets")
		#expect(skipping.clients.count > 10)
	}

	@Test("An idle connection is not polled until its timer")
	func idleSkipped() throws {
		var pair = try Pair(pollsEverySocket: false)
		_ = pair.connect(port: 40000)
		for _ in 0..<4 {
			for fromServer in [false, true] {
				var packets = fromServer ? pair.server.pollTCP(now: .zero) : pair.client.pollTCP(now: .zero)
				for index in 0..<packets.count {
					_ = pair.deliver(Packet.take(from: &packets[index]), toServer: !fromServer, now: .zero)
				}
			}
			pair.accept()
		}
		#expect(pair.accepted.count == 1)
		_ = pair.client.pollTCP(now: .milliseconds(1))
		let index = pair.clients[0].index
		let quiet = pair.client.tcpSockets[index].quiet
		#expect(quiet)
		// A send clears the mark, and the next pass transmits.
		_ = pair.send(pick: 0, server: false, length: 10)
		let cleared = !pair.client.tcpSockets[index].quiet
		#expect(cleared)
		#expect(pair.client.pollTCP(now: .milliseconds(2)).count == 1)
	}

	private static func releasedCount(_ stack: borrowing StackInterface) -> Int {
		var released = 0
		for index in stack.tcpSockets.indices where stack.tcpSockets[index].released { released += 1 }
		return released
	}

	/// Recompute every timer independently of the slot's quiet state.
	private static func fullScan(_ stack: borrowing StackInterface) -> Duration? {
		var earliest: Duration?
		for index in stack.tcpSockets.indices {
			if let next = stack.tcpSockets[index].current.nextDeadline {
				earliest = min(earliest ?? next, next)
			}
		}
		return earliest
	}

	private static func bytes(_ packets: borrowing UniqueArray<Packet>) -> [[UInt8]] {
		(0..<packets.count).map { Pair.copy(packets[$0]) }
	}
}

private struct SplitMix {
	var state: UInt64

	mutating func next(below bound: UInt64) -> UInt64 {
		state &+= 0x9e37_79b9_7f4a_7c15
		var z = state
		z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
		z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
		return (z ^ (z >> 31)) % bound
	}
}

private struct Pair: ~Copyable {
	var client: StackInterface
	var server: StackInterface
	let listener: TCPHandle
	var clients: [TCPHandle] = []
	var accepted: [TCPHandle] = []

	init(pollsEverySocket: Bool) throws {
		// The node configuration: keepalives, liveness and orphan bounds.
		client = StackInterface(configuration: .nodeRuntime)
		server = StackInterface(configuration: .nodeRuntime)
		client.tcpSequenceSecret = 1
		server.tcpSequenceSecret = 2
		client.tcpPollsEverySocket = pollsEverySocket
		server.tcpPollsEverySocket = pollsEverySocket
		try client.setAddresses([tcpRemote.address])
		try server.setAddresses([tcpLocal.address])
		listener = try server.listenTCP(at: tcpLocal)
	}

	mutating func connect(port: UInt16) -> Bool {
		guard
			let handle = try? client.connectTCP(
				from: TCPEndpoint(address: tcpRemote.address, port: port),
				to: tcpLocal
			)
		else { return false }
		clients.append(handle)
		return true
	}

	mutating func accept() {
		while let handle = try? server.acceptTCP(listener) { accepted.append(handle) }
	}

	private func handle(_ pick: UInt64, server: Bool) -> TCPHandle? {
		let handles = server ? accepted : clients
		return handles.isEmpty ? nil : handles[Int(pick % UInt64(handles.count))]
	}

	mutating func send(pick: UInt64, server isServer: Bool, length: Int) -> Int? {
		guard let handle = handle(pick, server: isServer) else { return nil }
		let bytes = [UInt8]((0..<length).map { UInt8(truncatingIfNeeded: $0) })
		return isServer
			? try? server.sendTCP(handle, bytes: bytes.span) : try? client.sendTCP(handle, bytes: bytes.span)
	}

	mutating func read(pick: UInt64, server isServer: Bool) -> [UInt8]? {
		guard let handle = handle(pick, server: isServer) else { return nil }
		let result =
			isServer
			? try? server.readTCP(handle, maximumLength: 2000, as: [UInt8].self)
			: try? client.readTCP(handle, maximumLength: 2000, as: [UInt8].self)
		switch consume result {
		case .some(.data(let bytes)): return bytes
		case .some(.finished): return [0xff, 0xff]
		case .some(.waiting): return []
		case .none: return nil
		}
	}

	mutating func close(pick: UInt64, server isServer: Bool) {
		guard let handle = handle(pick, server: isServer) else { return }
		if isServer { try? server.closeTCP(handle) } else { try? client.closeTCP(handle) }
	}

	mutating func release(pick: UInt64, server isServer: Bool) {
		guard let handle = handle(pick, server: isServer) else { return }
		if isServer {
			server.releaseTCP(handle)
			accepted.removeAll { $0 == handle }
		} else {
			client.releaseTCP(handle)
			clients.removeAll { $0 == handle }
		}
	}

	/// Delivers one packet and returns the receiver's immediate replies, which
	/// go straight back to the sender.
	mutating func deliver(_ packet: consuming Packet, toServer: Bool, now: Duration) -> [[UInt8]] {
		var replies = toServer ? server.process(packet, now: now) : client.process(packet, now: now)
		var copies: [[UInt8]] = []
		for index in 0..<replies.count {
			let reply = Packet.take(from: &replies[index])
			copies.append(Self.copy(reply))
			_ = toServer ? client.process(reply, now: now) : server.process(reply, now: now)
		}
		return copies
	}

	fileprivate static func copy(_ packet: borrowing Packet) -> [UInt8] {
		Array(copying: packet.bytes)
	}
}
