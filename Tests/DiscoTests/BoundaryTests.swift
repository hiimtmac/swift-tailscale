// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Disco
import Keys
import Testing

@Suite("Disco wire boundaries")
struct DiscoBoundaryTests {
	@Test("Header versus encrypted packet minimum lengths and corrupt magic")
	func wrapper() throws {
		let header = Header(
			senderPublicKey: .init(bytes: .init(repeating: 9)),
			nonce: .init(repeating: 8)
		)
		let sealed = [UInt8](0..<48)
		let bytes = try discoEncoded(capacity: 110) { output throws(WireError) in
			try Packet.write(header: header, sealedBody: sealed.span, to: &output)
		}
		for count in 0...bytes.count {
			let input = bytes.span.extracting(..<count)
			#expect(Header.isDiscoMessage(input) == (count >= 62))
			do {
				let packet = try Packet(input)
				#expect(count >= 78)
				#expect(packet.header.senderPublicKey == header.senderPublicKey)
				#expect(discoArray(packet.tag) == Array(sealed.prefix(16)))
				#expect(discoArray(packet.ciphertext) == Array(sealed[16..<(count - 62)]))
			} catch {
				#expect(count < 78 && error == .tooShort)
			}
		}
		for i in 0..<6 {
			var corrupt = bytes
			corrupt[i] ^= 1
			expectDisco(!Header.isDiscoMessage(corrupt.span))
			#expect(throws: WireError.wrongMagic) { _ = try Header(corrupt.span) }
			#expect(throws: WireError.wrongMagic) { _ = try Packet(corrupt.span) }
		}
		#expect(throws: WireError.tooShort) { _ = try Header([UInt8](repeating: 0, count: 61).span) }
	}

	@Test("Unknown identifiers stay inspectable; accessors cannot reinterpret another type")
	func types() throws {
		for type in UInt8.min...UInt8.max {
			let bytes: [UInt8] = [type, 255] + [UInt8](repeating: 0, count: 54)
			let plaintext = try Plaintext(bytes.span)
			#expect(plaintext.rawType == type)
			#expect(plaintext.version == 255)
			#expect((plaintext.type != nil) == (1...9).contains(type))
			if type != 1 { #expect(throws: WireError.wrongMessageType) { _ = try plaintext.ping() } }
			if type != 2 { #expect(throws: WireError.wrongMessageType) { _ = try plaintext.pong() } }
			if type != 3 {
				#expect(throws: WireError.wrongMessageType) { _ = try plaintext.callMeMaybe() }
			}
		}
	}

	@Test("Every short output fails without partial writes")
	func capacity() throws {
		let header = Header(
			senderPublicKey: .init(bytes: .init(repeating: 9)),
			nonce: .init(repeating: 8)
		)
		let tx = InlineArray<12, UInt8>(repeating: 7)
		let padding: [UInt8] = [5, 4, 3]
		let ping = Ping(
			transactionID: tx,
			nodeKey: .init(bytes: .init(repeating: 6)),
			padding: padding.span
		)
		let endpoint = Endpoint(address: .v4([1, 2, 3, 4]), port: 1234)
		let pong = Pong(transactionID: tx, source: endpoint)
		let endpoints = [endpoint, endpoint]
		let sealed = [UInt8](repeating: 1, count: 16)
		for kind in 0..<6 {
			let size = [62, 49, 32, 38, 18, 78][kind]
			for capacity in 1...size {
				withTemporaryAllocation(of: UInt8.self, capacity: capacity) { output in
					output.append(99)
					do throws(WireError) {
						switch kind {
						case 0: try header.write(to: &output)
						case 1: try ping.write(to: &output)
						case 2: try pong.write(to: &output)
						case 3: try CallMeMaybe.write(endpoints: endpoints.span, to: &output)
						case 4: try endpoint.write(to: &output)
						default: try Packet.write(header: header, sealedBody: sealed.span, to: &output)
						}
						Issue.record("Undersized write succeeded")
					} catch {
						#expect(error == .insufficientCapacity(required: size, available: capacity - 1))
					}
					#expect(output.count == 1)
					#expect(output.span[0] == 99)
				}
			}
		}
		for length in 0..<16 {
			let shortBody = [UInt8](repeating: 0, count: length)
			withTemporaryAllocation(of: UInt8.self, capacity: 100) { output in
				output.append(99)
				do throws(WireError) {
					try Packet.write(header: header, sealedBody: shortBody.span, to: &output)
					Issue.record("Accepted a sealed body without a complete tag")
				} catch {
					#expect(error == .tooShort)
				}
				#expect(output.count == 1 && output.span[0] == 99)
			}
		}
		let maximumCount = (Int.max - 2) / 18
		#expect(try CallMeMaybe.encodedSize(endpointCount: maximumCount) == 2 + 18 * maximumCount)
		#expect(throws: WireError.sizeOverflow) {
			_ = try CallMeMaybe.encodedSize(endpointCount: Int.max)
		}
		#expect(throws: WireError.sizeOverflow) { _ = try CallMeMaybe.encodedSize(endpointCount: -1) }
		#expect(try CallMeMaybe.encodedSize(endpointCount: 0) == 2)
		for length in [0, 17, 19] {
			#expect(throws: WireError.invalidEndpointLength) {
				_ = try Endpoint([UInt8](repeating: 0, count: length).span)
			}
		}
	}

	@Test("Nonzero padding survives a canonical round trip; empty lists encode")
	func preservation() throws {
		let bytes: [UInt8] = [1, 0] + Array(0..<48)
		let ping = try Plaintext(bytes.span).ping()
		let output = try discoEncoded(capacity: ping.encodedSize) { output throws(WireError) in
			try ping.write(to: &output)
		}
		#expect(output == bytes)
		let empty: [Endpoint] = []
		#expect(
			try discoEncoded(capacity: 2) { output throws(WireError) in
				try CallMeMaybe.write(endpoints: empty.span, to: &output)
			} == [
				3, 0,
			]
		)
	}
}
