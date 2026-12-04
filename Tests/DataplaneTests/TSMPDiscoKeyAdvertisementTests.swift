// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Keys
import Testing
import Wire

@testable import Dataplane

// Go v1.106 net/packet tsmp_test.go TestTSMPDiscoKeyAdvertisementMarshal and
// net/tstun wrap_test.go TestTSMPDisco (DX6).
@Suite("TSMP disco key advertisements")
struct TSMPDiscoKeyAdvertisementTests {
	static let key = DiscoPublicKey(bytes: InlineArray(repeating: UInt8(ascii: "a")))

	static func bytes(_ hex: String) -> [UInt8] {
		var result: [UInt8] = []
		var index = hex.startIndex
		while index < hex.endIndex {
			let next = hex.index(index, offsetBy: 2)
			result.append(UInt8(hex[index..<next], radix: 16)!)
			index = next
		}
		return result
	}

	static let v4Source = IPAddress.v4([1, 2, 3, 4])
	static let v4Destination = IPAddress.v4([4, 3, 2, 1])
	static func v6(_ hex: String) -> IPAddress {
		let bytes = bytes(hex)
		return .v6(InlineArray { bytes[$0] })
	}

	static let v6Source = v6("20010db8000000000000000000000001")  // 2001:db8::1
	static let v6Destination = v6("20010db8000000000000000000000002")  // 2001:db8::2

	@Test("TestTSMPDiscoKeyAdvertisementMarshal: Go's IPv4 and IPv6 bytes")
	func marshal() throws {
		let payload = [UInt8(ascii: "a")] + [UInt8](repeating: UInt8(ascii: "a"), count: 32)
		let v4 = try #require(
			TSMPDiscoKeyAdvertisement(source: Self.v4Source, destination: Self.v4Destination, key: Self.key)
		)
		#expect(v4.packet == Self.bytes("45000035000000004063705d") + [1, 2, 3, 4, 4, 3, 2, 1] + payload)
		let v6 = try #require(
			TSMPDiscoKeyAdvertisement(source: Self.v6Source, destination: Self.v6Destination, key: Self.key)
		)
		let v6Addresses =
			Self.bytes("20010db8000000000000000000000001") + Self.bytes("20010db8000000000000000000000002")
		#expect(v6.packet == Self.bytes("6000000000216340") + v6Addresses + payload)
		// wireguard-go's MaxPriorityMessageContentSize.
		#expect(v4.packet.count <= 512 && v6.packet.count <= 512)
		#expect(TSMPDiscoKeyAdvertisement(source: Self.v4Source, destination: Self.v6Destination, key: Self.key) == nil)
	}

	@Test("TestTSMPDisco: an advertisement parses back to its source and key, in both families")
	func parse() throws {
		for (source, destination) in [(Self.v4Source, Self.v4Destination), (Self.v6Source, Self.v6Destination)] {
			let sent = try #require(TSMPDiscoKeyAdvertisement(source: source, destination: destination, key: Self.key))
			let bytes = sent.packet
			let parsed = TSMPDiscoKeyAdvertisement(packet: bytes.span)
			let received = try #require(parsed)
			#expect(received == sent)
		}
	}

	@Test("Other TSMP types, short payloads and other protocols are not advertisements")
	func rejected() throws {
		let packet = try #require(
			TSMPDiscoKeyAdvertisement(source: Self.v4Source, destination: Self.v4Destination, key: Self.key)
		).packet
		var other = packet
		other[20] = UInt8(ascii: "p")  // TSMPTypePing
		var udp = packet
		udp[9] = 17
		let short = Array(packet.dropLast())
		let empty: [UInt8] = []
		for bytes in [other, udp, short, empty] {
			let parsed = TSMPDiscoKeyAdvertisement(packet: bytes.span)
			#expect(parsed == nil)
		}
	}

	/// A TSMP ping as Go's `tailscale ping --tsmp` sends it.
	static func ping(ipv6: Bool, identification: UInt32) -> [UInt8] {
		let payload: [UInt8] = [UInt8(ascii: "p"), 1, 2, 3, 4, 5, 6, 7, 8]
		if ipv6 {
			let flow = identification & 0x000f_ffff
			// Version 6, traffic class 0, then the 20-bit flow label.
			var header: [UInt8] = [0x60, UInt8(flow >> 16 & 0x0f), UInt8(flow >> 8 & 0xff), UInt8(flow & 0xff)]
			header += [0, UInt8(payload.count), 99, 64]
			return header + bytes("20010db8000000000000000000000001") + bytes("20010db8000000000000000000000002")
				+ payload
		}
		var header: [UInt8] = [
			0x45, 0, 0, UInt8(20 + payload.count), UInt8(identification >> 8), UInt8(identification & 0xff), 0, 0, 64,
			99, 0, 0, 1, 2, 3, 4, 4, 3, 2, 1,
		]
		var sum: UInt32 = 0
		for index in stride(from: 0, to: 20, by: 2) { sum += UInt32(header[index]) << 8 | UInt32(header[index + 1]) }
		while sum > 0xffff { sum = (sum & 0xffff) + (sum >> 16) }
		let checksum = ~UInt16(sum)
		header[10] = UInt8(checksum >> 8)
		header[11] = UInt8(checksum & 0xff)
		return header + payload
	}

	@Test("A TSMP pong swaps the addresses, inverts the identification and echoes the data")
	func pong() throws {
		let v4 = Self.ping(ipv6: false, identification: 0x1234)
		let parsed = TSMPPingRequest(packet: v4.span)
		let request = try #require(parsed)
		let reply = request.pong
		let parsedReply = try IPv4HeaderView(reply.span)
		#expect(Self.array(parsedReply.source) == [4, 3, 2, 1] && Self.array(parsedReply.destination) == [1, 2, 3, 4])
		#expect(parsedReply.identification == ~UInt16(0x1234) && parsedReply.protocolNumber == 99)
		#expect(Array(reply[20...]) == [UInt8(ascii: "o"), 1, 2, 3, 4, 5, 6, 7, 8, 0, 0])
		let v6 = Self.ping(ipv6: true, identification: 0xabcde)
		let parsed6 = TSMPPingRequest(packet: v6.span)
		let request6 = try #require(parsed6)
		let reply6 = request6.pong
		let header6 = try IPv6HeaderView(reply6.span)
		#expect(Self.array(header6.source) == Self.bytes("20010db8000000000000000000000002"))
		#expect(header6.flowLabel == ~UInt32(0xabcde) & 0x000f_ffff && header6.nextHeader == 99)
		#expect(Array(reply6[40...]) == [UInt8(ascii: "o"), 1, 2, 3, 4, 5, 6, 7, 8, 0, 0])
		// A disco key advertisement is not a ping.
		let advertisement = try #require(
			TSMPDiscoKeyAdvertisement(source: Self.v4Source, destination: Self.v4Destination, key: Self.key)
		).packet
		let notPing = TSMPPingRequest(packet: advertisement.span)
		#expect(notPing == nil)
	}

	static func array<let count: Int>(_ values: InlineArray<count, UInt8>) -> [UInt8] {
		values.indices.map { values[$0] }
	}
}
