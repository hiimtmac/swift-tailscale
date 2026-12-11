// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Tunnel

// wireguard-go's PeerPriorityMessageFunc (DX6): the initiator sends the message
// when it consumes the handshake response, the responder when the session is
// confirmed, each before queued data, and again on every rekey.
@Suite("Session establishment messages")
struct EstablishmentMessageTests {
	static let messageA = [UInt8](repeating: 0xa1, count: 53)
	static let messageB = [UInt8](repeating: 0xb2, count: 53)

	static func pair(
		a: [UInt8]? = messageA,
		b: [UInt8]? = messageB
	) -> EndpointPair {
		var pair = EndpointPair()
		let psk = InlineArray<32, UInt8>(repeating: 11)
		pair.a.upsertPeer(PeerConfig(id: PeerID(1), key: pair.bKey, psk: psk, establishmentMessage: a))
		pair.b.upsertPeer(PeerConfig(id: PeerID(1), key: pair.aKey, psk: psk, establishmentMessage: b))
		return pair
	}

	@Test("Each side sends its message first under the new session, and again on rekey")
	func ordering() throws {
		var pair = Self.pair()
		try pair.sendA(0, [1])
		try pair.recvB(1)
		try pair.recvA(2)
		// Initiator: the message, then the queued packet.
		try EndpointPair.shapes(pair.aToB, [.transportData, .transportData])
		try pair.recvB(3)
		#expect(pair.localB == [Self.messageA, EndpointPair.packet(1)])
		// Responder: its message once the first data confirms the session.
		try EndpointPair.shapes(pair.bToA, [.transportData])
		try pair.recvA(4)
		#expect(pair.localA == [Self.messageB])
		pair.localA = []
		pair.localB = []
		// wireguard-go's RekeyAfterTime: the next session carries the message too.
		try pair.sendA(125, [2])
		try pair.recvB(126)
		try pair.recvA(127)
		try pair.recvB(128)
		#expect(pair.localB == [EndpointPair.packet(2), Self.messageA])
		try pair.recvA(129)
		#expect(pair.localA == [Self.messageB])
	}

	@Test(
		"Absent, empty and over-512-byte messages are not sent",
		arguments: [nil, [], [UInt8](repeating: 1, count: 513)]
	)
	func unsent(_ message: [UInt8]?) throws {
		var pair = Self.pair(a: message, b: message)
		try pair.establish()
		#expect(pair.localA.isEmpty)
	}
}
