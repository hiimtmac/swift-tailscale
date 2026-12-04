// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART

/// Owned sockaddr values. Input bytes are borrowed only while parsing; no kernel
/// buffer or pointer survives the call. Darwin addresses are four-byte aligned.
enum BSDAddress: Equatable, Sendable {
	case ip(IPAddress, scope: UInt32)
	case link(index: UInt16, type: UInt8, name: String, hardware: [UInt8])
	case prefix(v4: UInt8?, v6: UInt8?)
	case unspecified

	static func parse(_ bytes: Span<UInt8>) throws(NetworkMonitorError) -> (address: Self?, consumed: Int) {
		guard bytes.count >= 2 else { throw .malformedMessage }
		let length = Int(bytes[0])
		let family = bytes[1]
		if length == 0, family == 0 {
			guard bytes.count >= 4 else { throw .malformedMessage }
			return (.unspecified, 4)
		}
		guard length >= 2 else { throw .malformedMessage }
		let padded = (length + 3) & ~3
		guard padded <= bytes.count else { throw .malformedMessage }
		let body = bytes.extracting(2..<length)
		let address: Self?
		// Darwin AF_INET 2, AF_LINK 18, AF_INET6 30; 0xff marks a netmask of either family.
		switch family {
		case 0: address = .unspecified
		case 2: address = try .ip(ipv4Body(body), scope: 0)
		case 30:
			guard body.count >= 6 else { throw .malformedMessage }
			let parsed = ipv6(body.extracting(6...))
			address = .ip(parsed.address, scope: parsed.scope)
		case 18:
			guard body.count >= 6 else { throw .malformedMessage }
			let index = body.bytes.load(fromByteOffset: 0, as: UInt16.self)
			let nameLength = body[3] == 255 ? 0 : Int(body[3])
			let hardwareLength = body[4] == 255 ? 0 : Int(body[4])
			let selectorLength = body[5] == 255 ? 0 : Int(body[5])
			guard 6 + nameLength + hardwareLength + selectorLength <= body.count else {
				throw .malformedMessage
			}
			var nameBytes: [UInt8] = []
			for i in 6..<(6 + nameLength) { nameBytes.append(body[i]) }
			var hardware: [UInt8] = []
			for i in (6 + nameLength)..<(6 + nameLength + hardwareLength) {
				hardware.append(body[i])
			}
			address = .link(
				index: index,
				type: body[2],
				name: String(decoding: nameBytes, as: UTF8.self),
				hardware: hardware
			)
		case 255:
			let v4 = body.count >= 2 ? prefixLength(ipv4(body.extracting(2...))) : nil
			let v6 = body.count >= 6 ? prefixLength(ipv6(body.extracting(6...)).address) : nil
			address = .prefix(v4: v4, v6: v6)
		default: address = nil
		}
		return (address, padded)
	}

	static func parseAll(_ bytes: Span<UInt8>) throws(NetworkMonitorError) -> [Self?] {
		var result: [Self?] = []
		var offset = 0
		while offset < bytes.count {
			let parsed = try parse(bytes.extracting(offset...))
			result.append(parsed.address)
			offset += parsed.consumed
		}
		return result
	}

	static func ipv4(_ bytes: Span<UInt8>) -> IPAddress {
		.v4(InlineArray<4, UInt8> { $0 < bytes.count ? bytes[$0] : 0 })
	}

	static func ipv4Body(_ bytes: Span<UInt8>) throws(NetworkMonitorError) -> IPAddress {
		guard bytes.count >= 2 else { throw .malformedMessage }
		return ipv4(bytes.extracting(2...))
	}

	static func ipv6(_ bytes: Span<UInt8>) -> (address: IPAddress, scope: UInt32) {
		var address = InlineArray<16, UInt8> { $0 < bytes.count ? bytes[$0] : 0 }
		var scope: UInt32 =
			bytes.count >= 20 ? bytes.bytes.load(fromByteOffset: 16, as: UInt32.self) : 0
		// KAME embeds the interface index in the second segment of link-local
		// unicast and interface/link-local multicast addresses. It takes precedence.
		if (address[0] == 0xfe && address[1] & 0xc0 == 0x80)
			|| (address[0] == 0xff && (address[1] & 0x0f == 1 || address[1] & 0x0f == 2))
		{
			let embedded = UInt32(address[2]) << 8 | UInt32(address[3])
			if embedded != 0 {
				scope = embedded
				address[2] = 0
				address[3] = 0
			}
		}
		return (.v6(address), scope)
	}

	static func prefixLength(_ address: IPAddress) -> UInt8? {
		var count: UInt8 = 0
		var seenZero = false
		for i in 0..<address.byteCount {
			for bit in (0..<8).reversed() {
				if address[i] & (1 << bit) == 0 {
					seenZero = true
				} else {
					if seenZero { return nil }
					count += 1
				}
			}
		}
		return count
	}
}
