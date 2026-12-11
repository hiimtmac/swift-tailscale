// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_disco_protocol at b44db0da2dc2.
import BART
import Compatibility
import Disco
import Keys
import Testing

@Suite("ts_disco_protocol::test")
struct DiscoWireTests {
	@Test("roundtrip_header")
	func header() throws {
		let key = DiscoPublicKey(bytes: InlineArray { UInt8($0) })
		let nonce = InlineArray<24, UInt8> { UInt8($0 + 32) }
		let header = Header(senderPublicKey: key, nonce: nonce)
		var bytes = try discoEncoded(capacity: Header.byteCount) { output throws(WireError) in
			try header.write(to: &output)
		}
		#expect(bytes.count == 62)
		#expect(Array(bytes.prefix(6)) == [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac])
		let parsed = try Header(bytes.span)
		#expect(parsed.senderPublicKey == key)
		#expect(discoArray(parsed.nonce.span) == discoArray(nonce.span))
		expectDisco(Header.isDiscoMessage(bytes.span))
		bytes.append(123)
		#expect(try Header(bytes.span).senderPublicKey == key)
	}

	@Test("roundtrip_ping")
	func authenticatedPing() throws {
		let tx = InlineArray<12, UInt8> { UInt8($0 + 1) }
		let node = NodePrivateKey().publicKey
		let padding: [UInt8] = []
		let message = try discoEncoded(capacity: 46) { output throws(WireError) in
			try Ping(transactionID: tx, nodeKey: node, padding: padding.span).write(to: &output)
		}
		let opened = try authenticatedRoundTrip(message)
		let ping = try Plaintext(opened.span).ping()
		#expect(discoArray(ping.transactionID.span) == discoArray(tx.span))
		#expect(ping.nodeKey == node)
		expectDisco(ping.padding.isEmpty)
	}

	@Test("roundtrip_pong")
	func authenticatedPong() throws {
		let tx = InlineArray<12, UInt8> { UInt8($0 + 1) }
		let source = Endpoint(address: .v6(.init(repeating: 0)), port: 1)
		let message = try discoEncoded(capacity: Pong.encodedSize) { output throws(WireError) in
			try Pong(transactionID: tx, source: source).write(to: &output)
		}
		let opened = try authenticatedRoundTrip(message)
		let pong = try Plaintext(opened.span).pong()
		#expect(discoArray(pong.transactionID.span) == discoArray(tx.span))
		#expect(pong.source == source)
	}

	@Test("roundtrip_callmemaybe")
	func authenticatedCallMeMaybe() throws {
		let endpoints = [
			Endpoint(address: .v6([0, 10, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), port: 80),
			Endpoint(address: .v6([0, 11, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), port: 8080),
			Endpoint(address: .v6([0, 12, 0, 13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), port: 1234),
		]
		let message = try discoEncoded(capacity: 56) { output throws(WireError) in
			try CallMeMaybe.write(endpoints: endpoints.span, to: &output)
		}
		let opened = try authenticatedRoundTrip(message)
		let cmm = try Plaintext(opened.span).callMeMaybe()
		#expect(cmm.count == endpoints.count)
		for i in endpoints.indices { #expect(cmm[i] == endpoints[i]) }
	}

	@Test("roundtrip_ping (wire only)", arguments: [0, 1, 31, 1200])
	func ping(paddingCount: Int) throws {
		let tx = InlineArray<12, UInt8> { UInt8($0 + 1) }
		let key = NodePublicKey(bytes: InlineArray { UInt8($0 + 2) })
		let padding = [UInt8](repeating: 0, count: paddingCount)
		let ping = Ping(transactionID: tx, nodeKey: key, padding: padding.span)
		let bytes = try discoEncoded(capacity: ping.encodedSize) { output throws(WireError) in
			try ping.write(to: &output)
		}
		#expect(bytes.count == 46 + paddingCount)
		let plaintext = try Plaintext(bytes.span)
		#expect(plaintext.type == .ping)
		#expect(plaintext.version == 0)
		let decoded = try plaintext.ping()
		#expect(discoArray(decoded.transactionID.span) == discoArray(tx.span))
		#expect(decoded.nodeKey == key)
		#expect(discoArray(decoded.padding) == padding)
	}

	@Test("roundtrip_pong (wire only)")
	func pong() throws {
		let tx = InlineArray<12, UInt8> { UInt8($0 + 1) }
		let pong = Pong(transactionID: tx, source: Endpoint(address: .v6(.init(repeating: 0)), port: 1))
		let bytes = try discoEncoded(capacity: Pong.encodedSize) { output throws(WireError) in
			try pong.write(to: &output)
		}
		let decoded = try Plaintext(bytes.span).pong()
		#expect(discoArray(decoded.transactionID.span) == discoArray(tx.span))
		#expect(decoded.source == pong.source)
	}

	@Test("roundtrip_callmemaybe (wire only)")
	func callMeMaybe() throws {
		let endpoints = [
			Endpoint(address: .v6([0, 10, 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), port: 80),
			Endpoint(address: .v6([0, 11, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), port: 8080),
			Endpoint(address: .v6([0, 12, 0, 13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), port: 1234),
		]
		let bytes = try discoEncoded(capacity: 56) { output throws(WireError) in
			try CallMeMaybe.write(endpoints: endpoints.span, to: &output)
		}
		let decoded = try Plaintext(bytes.span).callMeMaybe()
		#expect(decoded.count == 3)
		for i in endpoints.indices { #expect(decoded[i] == endpoints[i]) }
	}
}

private func authenticatedRoundTrip(_ message: [UInt8]) throws -> [UInt8] {
	let sender = DiscoKeyPair()
	let receiver = DiscoKeyPair()
	let nonce = InlineArray<24, UInt8> { UInt8($0 + 32) }
	let encrypted = try CryptoBox.seal(
		message.span,
		to: receiver.publicKey,
		using: sender,
		nonce: nonce
	)
	let header = try Header(encrypted.span)
	#expect(header.senderPublicKey == sender.publicKey)
	#expect(discoArray(header.nonce.span) == discoArray(nonce.span))
	let decrypted = try CryptoBox.open(encrypted.span, using: receiver.privateKey)
	#expect(decrypted == message)
	return decrypted
}

@Suite("ts_disco_protocol::endpoint::test")
struct DiscoEndpointTests {
	@Test("convert_basic")
	func convertBasic() throws {
		let bytes: [UInt8] = [
			0x26, 0x00, 0xab, 0xcd, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
			0x0a, 0x0b, 0xa5, 0xb5,
		]
		let address = IPAddress.v6([0x26, 0, 0xab, 0xcd, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
		let endpoint = try Endpoint(bytes.span)
		#expect(endpoint.address == address)
		#expect(endpoint.port == 0xa5b5)
		#expect(endpoint == Endpoint(address: address, port: 0xa5b5))
		let output = try discoEncoded(capacity: 18) { output throws(WireError) in
			try endpoint.write(to: &output)
		}
		#expect(output == bytes)
	}

	@Test("IPv4 mapping, literal IPv6, network byte order and endpoint ordering")
	func mapping() throws {
		let v4 = Endpoint(address: .v4([192, 0, 2, 1]), port: 0xffff)
		#expect(
			discoArray(v4.addressV6.span) == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 192, 0, 2, 1]
		)
		#expect(v4.address == .v4([192, 0, 2, 1]))
		#expect(Endpoint(address: .v6(v4.addressV6), port: v4.port) == v4)
		let compatible = Endpoint(
			address: .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1]),
			port: 0
		)
		#expect(!compatible.address.isIPv4)
		#expect(v4 < compatible)
		#expect(Endpoint(address: v4.address, port: 1) < v4)
	}
}

func discoEncoded(
	capacity: Int,
	_ write: (inout OutputSpan<UInt8>) throws(WireError) -> Void
) throws(WireError) -> [UInt8] {
	try withTemporaryAllocation(of: UInt8.self, capacity: capacity) { output throws(WireError) in
		try write(&output)
		return discoArray(output.span)
	}
}

func expectDisco(
	_ condition: Bool,
	sourceLocation: SourceLocation = #_sourceLocation
) {
	#expect(condition, sourceLocation: sourceLocation)
}
