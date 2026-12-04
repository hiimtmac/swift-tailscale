// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Reference-derived edge cases for tailscale-rs v0.6.1 ts_tunnel.
import Compatibility
import Keys
import RuntimeSupport
import Testing

@testable import Tunnel

@Suite("Tunnel endpoint receive and ownership policy")
struct EndpointSafetyTests {
	@Test("Queue keeps a burst below its capacity, including an incoming batch")
	func burst() throws {
		var p = EndpointPair()
		try p.sendA(0, Array(0..<20))
		try p.sendA(1, Array(20..<60))
		try p.recvB(2)
		try p.recvA(3)
		#expect(p.aToB.count == 60)
		try p.recvB(4)
		#expect(p.localB == (0..<60).map { EndpointPair.packet(UInt8($0)) })
	}

	@Test("Queue keeps the newest packets when a backlog exceeds its capacity")
	func overflow() {
		var queue = PacketQueue()
		for value in 0..<(PacketQueue.capacity + 8) {
			queue.append(Packet([UInt8(truncatingIfNeeded: value), UInt8(truncatingIfNeeded: value >> 8)].span))
		}
		var packets = queue.drain()
		let kept = packets.count
		var order: [Int] = []
		for index in 0..<kept {
			let bytes = EndpointPair.snapshot(Packet.take(from: &packets[index]))
			order.append(Int(bytes[0]) | Int(bytes[1]) << 8)
		}
		#expect(kept == PacketQueue.capacity)
		#expect(order == Array(8..<(PacketQueue.capacity + 8)))
		// The queue is reusable in arrival order after a wrapped drain.
		for value in 0..<3 { queue.append(Packet([UInt8(value), 0].span)) }
		var next = queue.drain()
		var restarted: [UInt8] = []
		for index in 0..<next.count { restarted.append(EndpointPair.snapshot(Packet.take(from: &next[index]))[0]) }
		#expect(restarted == [0, 1, 2])
	}

	@Test(
		"Nonzero reserved bytes and truncated tags never reach replay or confirmation state",
		arguments: [false, true]
	)
	func receiveGate(padding: Bool) throws {
		var p = EndpointPair()
		try p.sendA(0, [1])
		let initiation = p.aToB[0]
		for index in 1...3 {
			var bad = initiation
			bad[index] = 1
			p.aToB = [bad]
			try p.recvB(0, padding: padding)
			#expect(p.bToA.isEmpty)
		}
		p.aToB = [initiation]
		try p.recvB(1, padding: padding)
		let response = p.bToA[0]
		var badResponse = response
		badResponse[1] = 1
		p.bToA = [badResponse]
		try p.recvA(1, padding: padding)
		#expect(p.aToB.isEmpty)
		p.bToA = [response]
		try p.recvA(2, padding: padding)
		let encrypted = p.aToB[0]
		for index in 1...3 {
			var bad = encrypted
			bad[index] = 1
			p.aToB = [bad]
			try p.recvB(2, padding: padding)
			#expect(p.localB.isEmpty)
		}
		p.aToB = [Array(encrypted.prefix(31))]
		try p.recvB(2, padding: padding)
		#expect(p.localB.isEmpty)
		p.aToB = [encrypted]
		try p.recvB(3, padding: padding)
		#expect(p.localB == [EndpointPair.packet(1)])
		p.localB = []
		p.aToB = [encrypted]
		try p.recvB(4, padding: padding)
		#expect(p.localB.isEmpty)
	}

	@Test("Peer removal revokes every ID and cancels pending retries and queued packets")
	func removal() throws {
		var p = EndpointPair()
		try p.sendA(0, [1])
		let initiation = try EndpointPair.message(p.aToB[0])
		guard case .handshakeInitiation(let message) = initiation else { return }
		#expect(p.a.peerID(forSession: message.senderID) == PeerID(1))
		let key = p.a.peerKey(PeerID(1))!
		#expect(p.a.peerID(key) == PeerID(1))
		expectTunnel(p.a.removePeer(PeerID(1)))
		#expect(p.a.peerID(forSession: message.senderID) == nil)
		#expect(p.a.peerID(key) == nil)
		#expect(p.a.nextDispatchRange == nil)
		expectTunnel(!p.a.removePeer(PeerID(1)))
		p.aToB = []
		try p.eventA(6)
		try p.sendA(7, [2])
		#expect(p.aToB.isEmpty)
	}

	@Test("A retry releases the superseded session ID and rejects delayed responses")
	func retryIDs() throws {
		var p = EndpointPair()
		try p.sendA(0, [1])
		guard case .handshakeInitiation(let first) = try EndpointPair.message(p.aToB[0]) else { return }
		try p.recvB(1)
		try p.eventA(5)
		guard case .handshakeInitiation(let second) = try EndpointPair.message(p.aToB[0]) else {
			return
		}
		#expect(first.senderID != second.senderID)
		#expect(p.a.peerID(forSession: first.senderID) == nil)
		#expect(p.a.peerID(forSession: second.senderID) == PeerID(1))
		try p.recvA(6)
		try EndpointPair.shapes(p.aToB, [.handshakeInitiation])
		try p.recvB(7)
		try p.recvA(8)
		try p.recvB(9)
		#expect(p.localB == [EndpointPair.packet(1)])
	}

	@Test(
		"A batch of confirmed transport packets schedules one keepalive, not a follow-up",
		arguments: [1, 3]
	)
	func keepaliveBatch(count: Int) throws {
		var p = EndpointPair()
		try p.sendA(0, (1...count).map { UInt8($0) })
		try p.recvB(1)
		try p.recvA(2)
		try p.recvB(3)
		try p.eventB(12)
		try EndpointPair.shapes(p.bToA, [.transportData])
		p.bToA = []
		try p.eventB(23)
		#expect(p.bToA.isEmpty)
	}

	@Test("Multiple peers route independently after removing an earlier storage slot")
	func multiplePeers() throws {
		let clock = CookieClock()
		let keyA = NodePrivateKey()
		let keyB = NodePrivateKey()
		let keyC = NodePrivateKey()
		let publicA = keyA.publicKey
		let publicB = keyB.publicKey
		let publicC = keyC.publicKey
		var a = Endpoint(key: keyA, clock: clock)
		var b = Endpoint(key: keyB, clock: clock)
		a.upsertPeer(PeerConfig(id: PeerID(10), key: publicC, psk: .init(repeating: 4)))
		a.upsertPeer(PeerConfig(id: PeerID(20), key: publicB, psk: .init(repeating: 4)))
		b.upsertPeer(PeerConfig(id: PeerID(30), key: publicA, psk: .init(repeating: 4)))
		expectTunnel(a.removePeer(PeerID(10)))
		expectTunnel(a.peerID(publicC) == nil && a.peerID(publicB) == PeerID(20))
		let old = a.upsertPeer(PeerConfig(id: PeerID(20), key: publicB, psk: .init(repeating: 4)))
		#expect(old?.key == publicB && old?.id == PeerID(20))
		var initOutput = a.send(
			to: PeerID(20),
			packets: EndpointPair.packets([[1, 2, 3]]),
			unixTime: .zero
		)
		expectTunnel(initOutput.toPeers.count == 1 && initOutput.toPeers[0].peer == PeerID(20))
		guard
			case .handshakeInitiation(let initiation) = initOutput.toPeers[0].packet.messageForReceive()
		else {
			Issue.record("Missing initiation")
			return
		}
		var incoming = UniqueArray<Packet>()
		incoming.append(initOutput.toPeers.removeLast().packet)
		var response = b.receive(incoming, unixTime: .zero)
		expectTunnel(response.toPeers.count == 1 && response.toPeers[0].peer == PeerID(30))
		var answer = UniqueArray<Packet>()
		answer.append(response.toPeers.removeLast().packet)
		var confirmation = a.receive(answer, unixTime: .zero)
		expectTunnel(confirmation.toPeers.count == 1 && confirmation.toPeers[0].peer == PeerID(20))
		var transport = UniqueArray<Packet>()
		transport.append(confirmation.toPeers.removeLast().packet)
		let delivered = b.receive(transport, unixTime: .zero)
		expectTunnel(delivered.toLocal.count == 1 && delivered.toLocal[0].peer == PeerID(30))
		#expect(EndpointPair.snapshot(delivered.toLocal[0].packet) == [1, 2, 3])
		expectTunnel(a.removePeer(PeerID(20)))
		expectTunnel(a.peerID(forSession: initiation.senderID) == nil)
	}

	@Test("A peer whose node key changes handshakes with its new key")
	func rekeyedPeer() throws {
		let clock = CookieClock()
		let keyA = NodePrivateKey()
		let publicA = keyA.publicKey
		let oldB = NodePrivateKey()
		let newB = NodePrivateKey()
		let publicOldB = oldB.publicKey
		let publicNewB = newB.publicKey
		var a = Endpoint(key: keyA, clock: clock)
		var b = Endpoint(key: newB, clock: clock)
		a.upsertPeer(PeerConfig(id: PeerID(1), key: publicOldB, psk: .init(repeating: 0)))
		// Start a handshake toward the old key, then rotate before it completes.
		_ = a.send(to: PeerID(1), packets: EndpointPair.packets([[9]]), unixTime: .zero)
		a.upsertPeer(PeerConfig(id: PeerID(1), key: publicNewB, psk: .init(repeating: 0)))
		b.upsertPeer(PeerConfig(id: PeerID(2), key: publicA, psk: .init(repeating: 0)))
		expectTunnel(a.peerID(publicOldB) == nil && a.peerID(publicNewB) == PeerID(1))
		var initOutput = a.send(to: PeerID(1), packets: EndpointPair.packets([[1, 2, 3]]), unixTime: .zero)
		expectTunnel(initOutput.toPeers.count == 1)
		var incoming = UniqueArray<Packet>()
		incoming.append(initOutput.toPeers.removeLast().packet)
		var response = b.receive(incoming, unixTime: .zero)
		expectTunnel(response.toPeers.count == 1 && response.toPeers[0].peer == PeerID(2))
		var answer = UniqueArray<Packet>()
		answer.append(response.toPeers.removeLast().packet)
		var confirmation = a.receive(answer, unixTime: .zero)
		expectTunnel(confirmation.toPeers.count == 1)
		var transport = UniqueArray<Packet>()
		transport.append(confirmation.toPeers.removeLast().packet)
		let delivered = b.receive(transport, unixTime: .zero)
		expectTunnel(delivered.toLocal.count == 1)
		#expect(EndpointPair.snapshot(delivered.toLocal[0].packet) == [1, 2, 3])
	}

	@Test("A low-order peer key fails only that peer's handshake")
	func lowOrderPeer() {
		let clock = CookieClock()
		var a = Endpoint(key: NodePrivateKey(), clock: clock)
		a.upsertPeer(
			PeerConfig(id: PeerID(1), key: NodePublicKey(bytes: .init(repeating: 0)), psk: .init(repeating: 0))
		)
		a.upsertPeer(PeerConfig(id: PeerID(2), key: NodePrivateKey().publicKey, psk: .init(repeating: 0)))
		let rejected = a.send(to: PeerID(1), packets: EndpointPair.packets([[1]]), unixTime: .zero)
		expectTunnel(rejected.toPeers.isEmpty)
		let initiated = a.send(to: PeerID(2), packets: EndpointPair.packets([[1]]), unixTime: .zero)
		expectTunnel(initiated.toPeers.count == 1 && initiated.toPeers[0].peer == PeerID(2))
		_ = a.dispatchEvents(unixTime: .zero)
	}

	@Test("Unknown peers, unknown receiver IDs, and arbitrary datagrams are dropped")
	func invalidInput() throws {
		let clock = CookieClock()
		var endpoint = Endpoint(key: NodePrivateKey(), clock: clock)
		var packets: [[UInt8]] = [[], [0], Array(repeating: 255, count: 148)]
		for count in 0..<40 { packets.append(Array(repeating: 0, count: count)) }
		let output = endpoint.receive(EndpointPair.packets(packets), unixTime: .zero)
		expectTunnel(output.toLocal.isEmpty && output.toPeers.isEmpty)
		expectTunnel(endpoint.nextDispatchRange == nil)
		for packet in packets {
			let single = endpoint.receive(EndpointPair.packets([packet]), unixTime: .zero)
			expectTunnel(single.toLocal.isEmpty && single.toPeers.isEmpty)
			expectTunnel(endpoint.nextDispatchRange == nil)
		}
	}

	/// The scan reads deadlines cached per peer; removal shifts them with the peers,
	/// and replacing a rekeyed peer drops its pending retry.
	@Test("The dispatch scan follows peer removal and replacement")
	func dispatchScanAfterPeerChanges() throws {
		let clock = CookieClock()
		var endpoint = Endpoint(key: NodePrivateKey(), clock: clock)
		let keys = (0..<3).map { _ in NodePrivateKey().publicKey }
		for (offset, key) in keys.enumerated() {
			endpoint.upsertPeer(PeerConfig(id: PeerID(UInt32(offset + 1)), key: key, psk: .init(repeating: 4)))
		}
		expectTunnel(endpoint.nextDispatchRange == nil)
		// Each first send initiates a handshake whose retry starts 4.5 s later.
		_ = endpoint.send(to: PeerID(1), packets: EndpointPair.packets([[1]]), unixTime: .zero)
		clock.advance(to: .seconds(1))
		_ = endpoint.send(to: PeerID(3), packets: EndpointPair.packets([[3]]), unixTime: .zero)
		expectTunnel(endpoint.nextDispatchRange?.start.offset == .milliseconds(4500))
		expectTunnel(endpoint.removePeer(PeerID(1)))
		expectTunnel(endpoint.nextDispatchRange?.start.offset == .milliseconds(5500))
		endpoint.upsertPeer(PeerConfig(id: PeerID(3), key: NodePrivateKey().publicKey, psk: .init(repeating: 4)))
		expectTunnel(endpoint.nextDispatchRange == nil)
	}

	@Test("Late confirmation cannot activate an expired tentative session")
	func lateConfirmation() throws {
		var p = EndpointPair()
		try p.sendA(0, [1])
		try p.recvB(1)
		try p.recvA(2)
		try p.sendB(3, [2])
		try p.recvB(182)
		#expect(p.localB.isEmpty && p.bToA.isEmpty)
		try p.eventB(182)
		try p.sendB(183, [3])
		try EndpointPair.shapes(p.bToA, [.handshakeInitiation])
	}
}
