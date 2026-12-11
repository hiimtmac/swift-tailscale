// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Wire

extension ParserFuzz {
	static func ipv4(_ bytes: Span<UInt8>) {
		let expected: IPv4HeaderError?
		if bytes.count < 20 {
			expected = .truncated(required: 20, actual: bytes.count)
		} else if bytes[0] >> 4 != 4 {
			expected = .unexpectedVersion(bytes[0] >> 4)
		} else if bytes[0] & 15 < 5 {
			expected = .invalidHeaderLength(bytes[0] & 15)
		} else if bytes.count < Int(bytes[0] & 15) * 4 {
			expected = .truncated(required: Int(bytes[0] & 15) * 4, actual: bytes.count)
		} else {
			expected = nil
		}
		do {
			let view = try IPv4HeaderView(bytes)
			precondition(expected == nil)
			let length = Int(bytes[0] & 15) * 4
			precondition(view.version == 4 && view.ihl == bytes[0] & 15)
			precondition(view.headerLength == length)
			precondition(view.dscp == bytes[1] >> 2 && view.ecn == bytes[1] & 3)
			precondition(view.totalLength == word(bytes, 2))
			precondition(view.identification == word(bytes, 4))
			precondition(view.fragmentOffset == word(bytes, 6) & 0x1fff)
			precondition(view.dontFragment == (bytes[6] & 0x40 != 0))
			precondition(view.moreFragments == (bytes[6] & 0x20 != 0))
			precondition(view.isFragmentingPayload == (word(bytes, 6) & 0x3fff != 0))
			precondition(view.timeToLive == bytes[8] && view.protocolNumber == bytes[9])
			precondition(view.headerChecksum == word(bytes, 10))
			equal(view.bytes, bytes.extracting(..<length))
			equal(view.options, bytes.extracting(20..<length))
			let source = view.source
			let destination = view.destination
			equal(source.span, bytes.extracting(12..<16))
			equal(destination.span, bytes.extracting(16..<20))
			do {
				let payloadLength = try view.payloadLength()
				precondition(payloadLength == Int(word(bytes, 2)) - length)
			} catch {
				precondition(Int(word(bytes, 2)) < length)
				precondition(error == .totalLengthTooSmall(required: length, actual: Int(word(bytes, 2))))
			}
			precondition(view.calculateChecksum() == checksum(view.bytes, skipping: 10))
			precondition(view.isChecksumValid == (checksum(view.bytes) == 0))
		} catch {
			precondition(error == expected)
		}
	}

	static func ipv6(_ bytes: Span<UInt8>) {
		let expected: IPv6HeaderError?
		if bytes.count < 40 {
			expected = .truncated(required: 40, actual: bytes.count)
		} else if bytes[0] >> 4 != 6 {
			expected = .unexpectedVersion(bytes[0] >> 4)
		} else {
			expected = nil
		}
		do {
			let view = try IPv6HeaderView(bytes)
			precondition(expected == nil)
			precondition(view.version == 6 && view.headerLength == 40)
			let traffic = (bytes[0] & 15) << 4 | bytes[1] >> 4
			precondition(view.trafficClass == traffic)
			precondition(view.dscp == traffic >> 2 && view.ecn == traffic & 3)
			precondition(view.flowLabel == dword(bytes, 0) & 0x000f_ffff)
			precondition(view.payloadLength == word(bytes, 4))
			precondition(view.nextHeader == bytes[6] && view.hopLimit == bytes[7])
			let source = view.source
			let destination = view.destination
			equal(source.span, bytes.extracting(8..<24))
			equal(destination.span, bytes.extracting(24..<40))
			equal(view.bytes, bytes.extracting(..<40))
		} catch {
			precondition(error == expected)
		}
	}
}
