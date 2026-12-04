// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from tailscale-rs v0.6.1 ts_tunnel/src/endpoint.rs.
import Compatibility
import Keys
import Testing

@testable import Tunnel

struct EndpointPair: ~Copyable {
	let clock = CookieClock()
	var a: Endpoint<CookieClock>
	var b: Endpoint<CookieClock>
	let aKey: NodePublicKey
	let bKey: NodePublicKey
	var aToB: [[UInt8]] = []
	var bToA: [[UInt8]] = []
	var localA: [[UInt8]] = []
	var localB: [[UInt8]] = []

	/// `hybridA` and `hybridB` select each side's handshake type for its peer.
	init(
		hybridA: Bool = false,
		hybridB: Bool = false
	) {
		let ka = NodePrivateKey()
		let kb = NodePrivateKey()
		let pa = ka.publicKey
		let pb = kb.publicKey
		aKey = pa
		bKey = pb
		a = Endpoint(key: ka, clock: clock)
		b = Endpoint(key: kb, clock: clock)
		let psk = InlineArray<32, UInt8>(repeating: 11)
		a.upsertPeer(PeerConfig(id: PeerID(1), key: pb, psk: psk, hybrid: hybridA))
		b.upsertPeer(PeerConfig(id: PeerID(1), key: pa, psk: psk, hybrid: hybridB))
	}

	/// Reconfigures each side's handshake type for the same peer key.
	mutating func setHybrid(
		a hybridA: Bool,
		b hybridB: Bool
	) {
		let psk = InlineArray<32, UInt8>(repeating: 11)
		a.upsertPeer(PeerConfig(id: PeerID(1), key: bKey, psk: psk, hybrid: hybridA))
		b.upsertPeer(PeerConfig(id: PeerID(1), key: aKey, psk: psk, hybrid: hybridB))
	}

	mutating func at(_ seconds: Int) {
		clock.advance(to: .seconds(seconds))
	}

	static func packet(_ value: UInt8) -> [UInt8] {
		Array(repeating: value, count: 4)
	}

	static func packets(_ bytes: [[UInt8]]) -> UniqueArray<Packet> {
		var result = UniqueArray<Packet>()
		for packet in bytes { result.append(Packet(packet.span)) }
		return result
	}

	static func snapshot(_ packet: borrowing Packet) -> [UInt8] {
		tunnelArray(packet.bytes)
	}

	static func collect(
		_ output: consuming EndpointOutput,
		wire: inout [[UInt8]],
		local: inout [[UInt8]]
	) {
		for index in 0..<output.toPeers.count {
			#expect(output.toPeers[index].peer == PeerID(1))
			wire.append(snapshot(output.toPeers[index].packet))
		}
		for index in 0..<output.toLocal.count {
			#expect(output.toLocal[index].peer == PeerID(1))
			local.append(snapshot(output.toLocal[index].packet))
		}
	}

	mutating func sendA(
		_ time: Int,
		_ values: [UInt8]
	) throws {
		at(time)
		let result = a.send(
			to: PeerID(1),
			packets: Self.packets(values.map(Self.packet)),
			unixTime: .seconds(time)
		)
		Self.collect(result, wire: &aToB, local: &localA)
	}

	mutating func sendB(
		_ time: Int,
		_ values: [UInt8]
	) throws {
		at(time)
		let result = b.send(
			to: PeerID(1),
			packets: Self.packets(values.map(Self.packet)),
			unixTime: .seconds(time)
		)
		Self.collect(result, wire: &bToA, local: &localB)
	}

	mutating func recvA(
		_ time: Int,
		padding: Bool = false
	) throws {
		at(time)
		let packets = Self.packets(bToA + (padding ? [[]] : []))
		bToA = []
		let result = a.receive(packets, unixTime: .seconds(time))
		Self.collect(result, wire: &aToB, local: &localA)
	}

	mutating func recvB(
		_ time: Int,
		padding: Bool = false
	) throws {
		at(time)
		let packets = Self.packets(aToB + (padding ? [[]] : []))
		aToB = []
		let result = b.receive(packets, unixTime: .seconds(time))
		Self.collect(result, wire: &bToA, local: &localB)
	}

	mutating func eventA(_ time: Int) throws {
		at(time)
		let result = a.dispatchEvents(unixTime: .seconds(time))
		Self.collect(result, wire: &aToB, local: &localA)
	}

	mutating func eventB(_ time: Int) throws {
		at(time)
		let result = b.dispatchEvents(unixTime: .seconds(time))
		Self.collect(result, wire: &bToA, local: &localB)
	}

	static func message(_ bytes: [UInt8]) throws(MessageError) -> Message {
		try Message(bytes.span)
	}

	static func shapes(
		_ packets: [[UInt8]],
		_ types: [MessageType]
	) throws {
		#expect(packets.count == types.count)
		for (packet, type) in zip(packets, types) {
			#expect(try Message(packet.span).messageType == type)
			if type == .transportData { #expect(packet.count >= 32) }
		}
	}

	mutating func establish() throws {
		try sendA(0, [1])
		try recvB(1)
		try recvA(2)
		try recvB(3)
		#expect(localA.isEmpty && localB == [Self.packet(1)])
		localB = []
		#expect(aToB.isEmpty && bToA.isEmpty)
	}
}

@Suite("ts_tunnel::endpoint::tests")
struct EndpointTests {
	@Test("test_one_peer")
	func onePeer() throws {
		var p = EndpointPair()
		try p.sendA(0, [1, 2])
		try EndpointPair.shapes(p.aToB, [.handshakeInitiation])
		try p.sendA(1, [3])
		try EndpointPair.shapes(p.aToB, [.handshakeInitiation])
		try p.recvB(2)
		try EndpointPair.shapes(p.bToA, [.handshakeResponse])
		#expect(p.localB.isEmpty)
		try p.recvA(3)
		try EndpointPair.shapes(p.aToB, [.transportData, .transportData, .transportData])
		#expect(p.localA.isEmpty)
		try p.recvB(4)
		#expect(p.localB == [1, 2, 3].map(EndpointPair.packet))
		#expect(p.bToA.isEmpty)
		try p.sendB(5, [4])
		try EndpointPair.shapes(p.bToA, [.transportData])
		try p.recvA(6)
		#expect(p.localA == [EndpointPair.packet(4)] && p.aToB.isEmpty)
	}

	@Test("test_rotation_initiator")
	func rotationInitiator() throws {
		var p = EndpointPair()
		try p.establish()
		try p.sendA(125, [2])
		try EndpointPair.shapes(p.aToB, [.transportData, .handshakeInitiation])
		try p.recvB(126)
		#expect(p.localB == [EndpointPair.packet(2)])
		p.localB = []
		try EndpointPair.shapes(p.bToA, [.handshakeResponse])
		try p.recvA(127)
		#expect(p.localA.isEmpty)
		try EndpointPair.shapes(p.aToB, [.transportData])
		try p.recvB(128)
		#expect(p.localB.isEmpty)
	}

	@Test("test_rotation_responder")
	func rotationResponder() throws {
		var p = EndpointPair()
		try p.establish()
		try p.sendB(125, [2])
		try EndpointPair.shapes(p.bToA, [.transportData])
		try p.recvA(126)
		#expect(p.localA == [EndpointPair.packet(2)])
		p.localA = []
		try EndpointPair.shapes(p.aToB, [.handshakeInitiation])
		try p.recvB(127)
		#expect(p.localB.isEmpty)
		try EndpointPair.shapes(p.bToA, [.handshakeResponse])
		try p.recvA(128)
		#expect(p.localA.isEmpty)
		try EndpointPair.shapes(p.aToB, [.transportData])
		try p.recvB(129)
		#expect(p.localB.isEmpty)
	}

	@Test("test_handshake_timeout")
	func handshakeTimeout() throws {
		var p = EndpointPair()
		try p.sendA(0, [1])
		try EndpointPair.shapes(p.aToB, [.handshakeInitiation])
		p.aToB = []
		var at = 0
		while at + 5 < 90 {
			at += 5
			try p.eventA(at)
			try EndpointPair.shapes(p.aToB, [.handshakeInitiation])
			p.aToB = []
		}
		try p.eventA(at + 5)
		#expect(p.aToB.isEmpty)
		try p.sendA(at + 10, [2])
		try EndpointPair.shapes(p.aToB, [.handshakeInitiation])
		try p.recvB(at + 11)
		try EndpointPair.shapes(p.bToA, [.handshakeResponse])
		#expect(p.localB.isEmpty)
		try p.recvA(at + 12)
		try EndpointPair.shapes(p.aToB, [.transportData])
		#expect(p.localA.isEmpty)
		try p.recvB(at + 13)
		#expect(p.bToA.isEmpty && p.localB == [EndpointPair.packet(2)])
	}

	@Test("responder_timeout")
	func responderTimeout() throws {
		var p = EndpointPair()
		try p.sendA(0, [1])
		try EndpointPair.shapes(p.aToB, [.handshakeInitiation])
		try p.recvB(1)
		try EndpointPair.shapes(p.bToA, [.handshakeResponse])
		p.bToA = []
		try p.eventB(182)
		try p.sendB(183, [1])
		try EndpointPair.shapes(p.bToA, [.handshakeInitiation])
	}

	@Test("responder_timeout_with_packets")
	func responderTimeoutWithPackets() throws {
		var p = EndpointPair()
		try p.sendA(0, [1])
		try EndpointPair.shapes(p.aToB, [.handshakeInitiation])
		try p.recvB(1)
		try EndpointPair.shapes(p.bToA, [.handshakeResponse])
		p.bToA = []
		try p.sendB(2, [2])
		#expect(p.bToA.isEmpty)
		try p.eventB(182)
		#expect(p.bToA.isEmpty)
		try p.eventA(182)
		#expect(p.aToB.isEmpty)
		try p.sendB(183, [3])
		try p.recvA(184)
		try p.recvB(185)
		try EndpointPair.shapes(p.bToA, [.transportData])
		try p.recvA(186)
		#expect(p.localB.isEmpty && p.localA == [EndpointPair.packet(3)])
	}
}
