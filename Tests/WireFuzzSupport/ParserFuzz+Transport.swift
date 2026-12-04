// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Wire

extension ParserFuzz {
	static func udp(_ bytes: Span<UInt8>) {
		do {
			let view = try UDPHeaderView(bytes)
			precondition(bytes.count >= 8 && view.headerLength == 8)
			precondition(view.sourcePort == word(bytes, 0))
			precondition(view.destinationPort == word(bytes, 2))
			precondition(view.length == word(bytes, 4))
			precondition(view.checksum == word(bytes, 6))
			equal(view.bytes, bytes.extracting(..<8))
			let payload = bytes.extracting(8...)
			// Zero addresses isolate the pseudo-header's length/protocol terms. UDP
			// uses the stored length even when it disagrees with the actual payload.
			let expected = checksum(bytes, skipping: 6, pseudo: UInt64(word(bytes, 4)) + 17)
			let encoded = expected == 0 ? UInt16.max : expected
			let zero4 = InlineArray<4, UInt8>(repeating: 0)
			let zero6 = InlineArray<16, UInt8>(repeating: 0)
			precondition(
				(try? view.calculateChecksumIPv4(source: zero4, destination: zero4, payload: payload))
					== encoded
			)
			precondition(
				(try? view.calculateChecksumIPv6(source: zero6, destination: zero6, payload: payload))
					== encoded
			)
		} catch {
			precondition(bytes.count < 8)
			precondition(error == .truncated(required: 8, actual: bytes.count))
		}
	}

	static func tcp(_ bytes: Span<UInt8>) {
		let expected: TCPHeaderError?
		if bytes.count < 20 {
			expected = .truncated(required: 20, actual: bytes.count)
		} else if bytes[12] >> 4 < 5 {
			expected = .dataOffsetTooSmall(bytes[12] >> 4)
		} else if bytes.count < Int(bytes[12] >> 4) * 4 {
			expected = .truncated(required: Int(bytes[12] >> 4) * 4, actual: bytes.count)
		} else {
			expected = nil
		}
		do {
			let view = try TCPHeaderView(bytes)
			precondition(expected == nil)
			let length = Int(bytes[12] >> 4) * 4
			precondition(view.headerLength == length && view.dataOffset == bytes[12] >> 4)
			precondition(view.sourcePort == word(bytes, 0))
			precondition(view.destinationPort == word(bytes, 2))
			precondition(view.sequenceNumber == dword(bytes, 4))
			precondition(view.acknowledgmentNumber == dword(bytes, 8))
			precondition(view.ns == (bytes[12] & 1 != 0))
			precondition(view.fin == (bytes[13] & 1 != 0))
			precondition(view.syn == (bytes[13] & 2 != 0))
			precondition(view.rst == (bytes[13] & 4 != 0))
			precondition(view.psh == (bytes[13] & 8 != 0))
			precondition(view.ack == (bytes[13] & 16 != 0))
			precondition(view.urg == (bytes[13] & 32 != 0))
			precondition(view.ece == (bytes[13] & 64 != 0))
			precondition(view.cwr == (bytes[13] & 128 != 0))
			precondition(view.windowSize == word(bytes, 14))
			precondition(view.checksum == word(bytes, 16))
			precondition(view.urgentPointer == word(bytes, 18))
			equal(view.bytes, bytes.extracting(..<length))
			equal(view.options, bytes.extracting(20..<length))
			tcpOptions(view.options)
			let payload = bytes.extracting(length...)
			let expectedChecksum = checksum(bytes, skipping: 16, pseudo: UInt64(bytes.count) + 6)
			let zero4 = InlineArray<4, UInt8>(repeating: 0)
			let zero6 = InlineArray<16, UInt8>(repeating: 0)
			precondition(
				(try? view.calculateChecksumIPv4(source: zero4, destination: zero4, payload: payload))
					== expectedChecksum
			)
			precondition(
				(try? view.calculateChecksumIPv6(source: zero6, destination: zero6, payload: payload))
					== expectedChecksum
			)
		} catch {
			precondition(error == expected)
		}
	}
}
