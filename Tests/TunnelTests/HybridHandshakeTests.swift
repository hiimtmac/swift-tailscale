// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// tailscale/wireguard-go a1800e9c5305 TestHybridHandshake, TestHybridInitiatorOnly,
// TestHybridResponderOnly and TestRetryEncoding, against the pinned fork's own
// deterministic handshake (`scripts/references/fixtures.py write hybrid-handshake`).
import Compatibility
import CryptoPrimitives
import Keys
import Testing

@testable import Noise
@testable import Tunnel

/// The Go fixture's records, keyed by name.
struct HybridVectors {
	let bytes: [String: [UInt8]]

	init() {
		var bytes: [String: [UInt8]] = [:]
		for line in HybridHandshakeVectors.records.split(separator: "\n") {
			let fields = line.split(separator: " ")
			let hex = Array(fields[1].utf8)
			bytes[String(fields[0])] = stride(from: 0, to: hex.count, by: 2).map { index in
				UInt8(String(decoding: hex[index..<(index + 2)], as: UTF8.self), radix: 16)!
			}
		}
		self.bytes = bytes
	}

	subscript(_ name: String) -> [UInt8] { bytes[name]! }

	func key(_ name: String) throws -> NodePrivateKey {
		let value = self[name]
		return try NodePrivateKey(bytes: InlineArray { value[$0] })
	}

	var psk: InlineArray<32, UInt8> {
		let value = self["psk"]
		return InlineArray { value[$0] }
	}

	/// Go's initiator, rebuilt from its ephemeral keys and timestamp: the
	/// initiation packet and the pending Noise state that sent it.
	func initiator(
		prefix: String = "",
		retry: Bool = false
	) throws -> GoInitiator {
		let responder = try key("responderStatic").publicKey
		var packet = [UInt8](repeating: 0, count: HybridHandshakeInitiation.size)
		packet[0] = 1
		if retry { packet[3] = 0x80 }
		let goPacket = self[prefix + "initiation"]
		for index in 4..<8 { packet[index] = goPacket[index] }
		let timestamp = self[prefix + "timestamp"]
		let seed = self[prefix + "kemSeed"]
		let prologue = wireGuardPrologue
		let noise: HybridSentHandshake<Node>
		do {
			var bytes = packet.mutableSpan
			var noiseBytes = bytes._mutatingExtracting(8..<(HybridHandshakeInitiation.size - 32))
			noise = try HybridSentHandshake(
				staticKey: key("initiatorStatic"),
				ephemeralKey: key(prefix + "ephemeral"),
				kemKey: MLKEMDecapsulationKey(seed: seed.span),
				peerStaticKey: responder,
				prologue: prologue.span,
				payload: timestamp.span,
				output: &noiseBytes
			)
		}
		let macs = MACSender(peerKey: responder, clock: CookieClock())
		do {
			var bytes = packet.mutableSpan
			macs.writeMACs(to: &bytes)
		}
		return GoInitiator(packet: packet, noise: noise)
	}
}

struct GoInitiator: ~Copyable {
	let packet: [UInt8]
	var noise: HybridSentHandshake<Node>
}

/// Opens Go's `Seal(nil, zeroNonce, message, nil)` output.
private func openGo(
	_ sealed: [UInt8],
	with cipher: borrowing ChaCha20Poly1305
) throws -> [UInt8] {
	var message = Array(sealed[..<(sealed.count - 16)])
	let tag = InlineArray<16, UInt8> { sealed[sealed.count - 16 + $0] }
	do {
		var bytes = message.mutableSpan
		try cipher.open(nonce: InlineArray(repeating: 0), authenticating: Span(), inPlace: &bytes, tag: tag)
	}
	return message
}

private func sealGo(
	_ plaintext: String,
	with cipher: borrowing ChaCha20Poly1305
) throws -> [UInt8] {
	var message = Array(plaintext.utf8)
	let tag: InlineArray<16, UInt8>
	do {
		var bytes = message.mutableSpan
		tag = try cipher.seal(nonce: InlineArray(repeating: 0), authenticating: Span(), inPlace: &bytes)
	}
	for index in 0..<16 { message.append(tag[index]) }
	return message
}

@Suite("tailscale/wireguard-go hybrid IKhfs+psk2 handshake")
struct HybridHandshakeTests {
	let vectors = HybridVectors()

	@Test("Go's hybrid initiation is reproduced byte for byte, and Go's response finishes it")
	func goInitiator() throws {
		var initiator = try vectors.initiator()
		#expect(initiator.packet == vectors["initiation"])
		let response = vectors["response"]
		#expect(response.count == HybridHandshakeResponse.size)
		let noise = Array(response[12..<(response.count - 32)])
		let staticKey = try vectors.key("initiatorStatic")
		let session = try initiator.noise.finish(packet: noise.span, staticKey: staticKey, psk: vectors.psk)
		let isInitiator = session.role == .initiator
		#expect(isInitiator)
		let opened = try openGo(vectors["responderTransport"], with: session.responderToInitiator)
		#expect(String(decoding: opened, as: UTF8.self) == "hybrid responder")
		let sealed = try sealGo("hybrid initiator", with: session.initiatorToResponder)
		#expect(sealed == vectors["initiatorTransport"])
		// Success destroys the pending secrets.
		do {
			_ = try initiator.noise.finish(packet: noise.span, staticKey: staticKey, psk: vectors.psk)
			Issue.record("a finished handshake finished again")
		} catch {
			#expect(error == .alreadyFinished)
		}
	}

	@Test("A Swift responder accepts Go's initiation; its response finishes Go's initiator state")
	func swiftResponder() throws {
		let responderKey = try vectors.key("responderStatic")
		let initiatorKey = try vectors.key("initiatorStatic")
		let initiation = vectors["initiation"]
		let received = try ReceivedHandshake(packet: initiation.span, staticKey: responderKey)
		let (isHybrid, isRetry, peer) = (received.isHybrid, received.isRetry, received.peerStaticKey)
		let timestamp = tunnelArray(received.timestamp.bytes.span)
		#expect(isHybrid && !isRetry)
		#expect(peer == initiatorKey.publicKey)
		#expect(timestamp == vectors["timestamp"])
		var handshake = Handshake(peerKey: initiatorKey.publicKey, clock: CookieClock())
		let response = try handshake.respondHybrid(to: received, senderID: SessionID(7), psk: vectors.psk)
		let bytes = tunnelArray(response.bytes)
		#expect(bytes.count == HybridHandshakeResponse.size && bytes[0] == 2 && bytes[3] == 0)
		let macsVerify = MACReceiver(localKey: initiatorKey.publicKey).verifyMACs(bytes.span)
		#expect(macsVerify)
		guard case .hybridHandshakeResponse(let message) = try Message(bytes.span) else {
			Issue.record("not a hybrid response")
			return
		}
		#expect(message.senderID == SessionID(7))
		#expect(message.receiverID.rawValue == UInt32(littleEndianBytes: vectors["initiationSender"]))

		var initiator = try vectors.initiator()
		let session = try initiator.noise.finish(packet: message.noise.span, staticKey: initiatorKey, psk: vectors.psk)
		// The responder's session confirms with the initiator's first packet.
		var data = [UInt8](repeating: 0, count: 32)
		data[0] = 4
		data[4] = 7
		var plaintext = [UInt8](repeating: 0, count: 0)
		let tag: InlineArray<16, UInt8>
		do {
			var span = plaintext.mutableSpan
			tag = try session.initiatorToResponder.seal(
				nonce: InlineArray(repeating: 0),
				authenticating: Span(),
				inPlace: &span
			)
		}
		for index in 0..<16 { data[16 + index] = tag[index] }
		var confirm = data
		do {
			var span = confirm.mutableSpan
			_ = try handshake.confirm(inPlace: &span)
		}
		#expect(handshake.sessionID == nil)
	}

	@Test("TestRetryEncoding: Go's retry bit is accepted on hybrid initiations and echoed in responses")
	func retry() throws {
		let retry = vectors["retryinitiation"]
		let marked = HandshakeRetry.isMarkedHybridInitiation(retry.span)
		let first = vectors["initiation"]
		let firstMarked = HandshakeRetry.isMarkedHybridInitiation(first.span)
		let accepted = Packet(retry.span).messageForReceive() != nil
		#expect(retry[3] == 0x80 && marked && !firstMarked && accepted)
		let rebuilt = try vectors.initiator(prefix: "retry", retry: true).packet
		#expect(rebuilt == retry)
		let initiatorKey = try vectors.key("initiatorStatic")
		let received = try ReceivedHandshake(packet: retry.span, staticKey: vectors.key("responderStatic"))
		let isRetry = received.isRetry
		#expect(isRetry)
		var handshake = Handshake(peerKey: initiatorKey.publicKey, clock: CookieClock())
		let response = try handshake.respondHybrid(to: received, senderID: SessionID(9), psk: vectors.psk)
		let bytes = tunnelArray(response.bytes)
		let responseAccepted = Packet(bytes.span).messageForReceive() != nil
		#expect(bytes[3] == 0x80 && responseAccepted)
	}

	@Test("The retry bit is rejected on transport and cookie messages, as other reserved bits are")
	func reservedBits() {
		func accepted(_ bytes: [UInt8]) -> Bool { Packet(bytes.span).messageForReceive() != nil }
		var transport = [UInt8](repeating: 0, count: 32)
		transport[0] = 4
		#expect(accepted(transport))
		transport[3] = 0x80
		#expect(!accepted(transport))
		var cookie = [UInt8](repeating: 0, count: 64)
		cookie[0] = 3
		cookie[3] = 0x80
		#expect(!accepted(cookie))
		var initiation = vectors["initiation"]
		initiation[3] = 0x40
		#expect(!accepted(initiation))
	}

	@Test("Hybrid messages round-trip through Message at their Go sizes")
	func messages() throws {
		for name in ["initiation", "response", "retryinitiation"] {
			let bytes = vectors[name]
			let message = try Message(bytes.span)
			#expect(message.encodedSize == bytes.count)
			let written = try Packet(count: bytes.count) { (output: inout OutputSpan<UInt8>) throws(MessageError) in
				try message.write(to: &output)
			}
			#expect(tunnelArray(written.bytes) == bytes)
		}
		let short = Array(vectors["initiation"].dropLast())
		#expect(throws: MessageError.invalidLength(expected: 148, actual: 1347)) {
			_ = try Message(short.span)
		}
	}

	@Test("TestHybridInitiatorOnly and TestHybridResponderOnly: handshake types never cross")
	func mismatch() throws {
		for (hybridA, hybridB) in [(true, false), (false, true)] {
			var pair = EndpointPair(hybridA: hybridA, hybridB: hybridB)
			try pair.sendA(0, [1])
			#expect(pair.aToB.count == 1 && pair.aToB[0].count == (hybridA ? 1348 : 148))
			try pair.recvB(1)
			#expect(pair.bToA.isEmpty && pair.localB.isEmpty)
		}
		// A classic response, addressed and MAC'd correctly, cannot finish a
		// hybrid attempt; nor the reverse.
		let local = NodePrivateKey()
		let peer = NodePrivateKey().publicKey
		let timestamp = TAI64N(bytes: InlineArray(repeating: 1))
		let macs = MACSender(peerKey: local.publicKey, clock: CookieClock())
		var classicResponse = [UInt8](repeating: 0, count: 92)
		classicResponse[0] = 2
		classicResponse[8] = 1
		var hybridResponse = [UInt8](repeating: 0, count: HybridHandshakeResponse.size)
		hybridResponse[0] = 2
		hybridResponse[8] = 1
		do {
			var bytes = classicResponse.mutableSpan
			macs.writeMACs(to: &bytes)
		}
		do {
			var bytes = hybridResponse.mutableSpan
			macs.writeMACs(to: &bytes)
		}
		var hybrid = Handshake(peerKey: peer, clock: CookieClock())
		_ = try hybrid.initiateHybrid(staticKey: local, senderID: SessionID(1), timestamp: timestamp)
		do {
			_ = try hybrid.finish(packet: classicResponse.span, staticKey: local, psk: InlineArray(repeating: 0))
			Issue.record("a classic response finished a hybrid attempt")
		} catch {
			#expect(error == .wrongHandshakeType)
		}
		var classic = Handshake(peerKey: peer, clock: CookieClock())
		_ = try classic.initiate(staticKey: local, senderID: SessionID(1), timestamp: timestamp)
		do {
			_ = try classic.finish(packet: hybridResponse.span, staticKey: local, psk: InlineArray(repeating: 0))
			Issue.record("a hybrid response finished a classic attempt")
		} catch {
			#expect(error == .wrongHandshakeType)
		}
	}

	@Test("TestHybridHandshake: hybrid endpoints exchange data, and retries carry the retry bit")
	func endpoints() throws {
		var pair = EndpointPair(hybridA: true, hybridB: true)
		try pair.sendA(0, [1, 2])
		#expect(pair.aToB.map(\.count) == [1348] && pair.aToB[0][3] == 0)
		try pair.recvB(1)
		#expect(pair.bToA.map(\.count) == [1196] && pair.bToA[0][3] == 0)
		try pair.recvA(2)
		try EndpointPair.shapes(pair.aToB, [.transportData, .transportData])
		try pair.recvB(3)
		#expect(pair.localB == [1, 2].map(EndpointPair.packet))
		try pair.sendB(4, [3])
		try pair.recvA(5)
		#expect(pair.localA == [EndpointPair.packet(3)])

		// An unanswered initiation is retried 4.5-5.5 s later, marked.
		var lost = EndpointPair(hybridA: true, hybridB: true)
		try lost.sendA(0, [1])
		lost.aToB = []
		try lost.eventA(6)
		#expect(lost.aToB.map(\.count) == [1348] && lost.aToB[0][3] == 0x80)
		try lost.recvB(7)
		#expect(lost.bToA.map(\.count) == [1196] && lost.bToA[0][3] == 0x80)
		try lost.recvA(8)
		try lost.recvB(9)
		#expect(lost.localB == [EndpointPair.packet(1)])
	}

	@Test("A handshake type change keeps established sessions; the next rotation uses the new type")
	func typeChangeKeepsSessions() throws {
		for (from, to) in [(false, true), (true, false)] {
			var pair = EndpointPair(hybridA: from, hybridB: from)
			try pair.establish()
			pair.setHybrid(a: to, b: to)
			try pair.sendA(10, [2])
			try EndpointPair.shapes(pair.aToB, [.transportData])
			try pair.recvB(11)
			#expect(pair.localB == [EndpointPair.packet(2)])
			pair.localB = []
			// wireguard-go's RekeyAfterTime (120 s) starts a handshake of the new type.
			try pair.sendA(125, [3])
			try EndpointPair.shapes(pair.aToB, [.transportData, .handshakeInitiation])
			#expect(pair.aToB.last?.count == (to ? 1348 : 148))
			try pair.recvB(126)
			#expect(pair.localB == [EndpointPair.packet(3)])
			#expect(pair.bToA.map(\.count) == [to ? 1196 : 92])
			try pair.recvA(127)
			try pair.recvB(128)
			try pair.sendB(129, [4])
			try pair.recvA(130)
			#expect(pair.localA == [EndpointPair.packet(4)])
		}
	}

	@Test("An attempt sent before a handshake type change cannot finish; its retry uses the new type")
	func typeChangeDuringHandshake() throws {
		for (from, to) in [(false, true), (true, false)] {
			// The responder answers before its change; the initiator changes first.
			var pair = EndpointPair(hybridA: from, hybridB: from)
			try pair.sendA(0, [1])
			try pair.recvB(1)
			#expect(pair.bToA.map(\.count) == [from ? 1196 : 92])
			pair.setHybrid(a: to, b: to)
			try pair.recvA(2)
			#expect(pair.aToB.isEmpty && pair.localA.isEmpty)
			// The old type's initiation is dropped by a changed responder.
			var stale = EndpointPair(hybridA: from, hybridB: to)
			try stale.sendA(0, [1])
			try stale.recvB(1)
			#expect(stale.bToA.isEmpty)

			// The retry, 4.5-5.5 s later, uses the new type and delivers the queue.
			try pair.eventA(7)
			#expect(pair.aToB.map(\.count) == [to ? 1348 : 148])
			if to { #expect(pair.aToB[0][3] == 0x80) }
			try pair.recvB(8)
			#expect(pair.bToA.map(\.count) == [to ? 1196 : 92])
			try pair.recvA(9)
			try EndpointPair.shapes(pair.aToB, [.transportData])
			try pair.recvB(10)
			#expect(pair.localB == [EndpointPair.packet(1)])
		}
	}
}

extension UInt32 {
	init(littleEndianBytes bytes: [UInt8]) {
		self = bytes.reversed().reduce(0) { $0 << 8 | UInt32($1) }
	}
}
