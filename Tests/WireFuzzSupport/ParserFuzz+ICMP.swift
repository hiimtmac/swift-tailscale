// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Wire

extension ParserFuzz {
	static func icmpv4(_ bytes: Span<UInt8>) {
		let expected: ICMPv4Error?
		if bytes.count < 8 {
			expected = .truncated(required: 8, actual: bytes.count)
		} else if bytes[0] == 13 || bytes[0] == 14, bytes[1] == 0, bytes.count != 20 {
			expected = .timestampLength(type: bytes[0], actual: bytes.count)
		} else {
			expected = nil
		}
		do {
			let view = try ICMPv4View(bytes)
			precondition(expected == nil)
			let timestamp = (bytes[0] == 13 || bytes[0] == 14) && bytes[1] == 0
			precondition(view.headerLength == (timestamp ? 20 : 8))
			equal(view.bytes, bytes)
			equal(view.payload, bytes.extracting(view.headerLength...))
			precondition(view.type == bytes[0] && view.code == bytes[1])
			precondition(view.checksum == word(bytes, 2))
			let data = view.bytes5to8
			equal(data.span, bytes.extracting(4..<8))
			precondition(view.calculateChecksum() == checksum(bytes, skipping: 2))
			precondition(view.isChecksumValid == (checksum(bytes) == 0))
			check(view.icmpType, bytes)
		} catch {
			precondition(error == expected)
		}
	}

	static func icmpv6(_ bytes: Span<UInt8>) {
		do {
			let view = try ICMPv6View(bytes)
			precondition(bytes.count >= 8 && view.headerLength == 8)
			equal(view.bytes, bytes)
			equal(view.payload, bytes.extracting(8...))
			precondition(view.type == bytes[0] && view.code == bytes[1])
			precondition(view.checksum == word(bytes, 2))
			let data = view.bytes5to8
			equal(data.span, bytes.extracting(4..<8))
			let zero = InlineArray<16, UInt8>(repeating: 0)
			let pseudo = UInt64(bytes.count) + 58
			precondition(
				view.calculateChecksum(source: zero, destination: zero)
					== checksum(bytes, skipping: 2, pseudo: pseudo)
			)
			precondition(
				view.isChecksumValid(source: zero, destination: zero)
					== (checksum(bytes, pseudo: pseudo) == 0)
			)
			check(view.icmpType, bytes)
		} catch {
			precondition(bytes.count < 8)
			precondition(error == .truncated(required: 8, actual: bytes.count))
		}
	}

	private static func echo(
		_ value: ICMPEchoHeader,
		_ bytes: Span<UInt8>
	) {
		precondition(value.id == word(bytes, 4) && value.sequence == word(bytes, 6))
	}

	private static func check(
		_ value: ICMPv4Type,
		_ bytes: Span<UInt8>
	) {
		let type = bytes[0]
		let code = bytes[1]
		switch value {
		case .unknown(let actualType, let actualCode, let data):
			let known =
				((type == 0 || type == 8 || type == 13 || type == 14) && code == 0)
				|| (type == 3 && code <= 15) || (type == 5 && code <= 3)
				|| (type == 11 && code <= 1) || (type == 12 && code <= 2)
			precondition(!known && actualType == type && actualCode == code)
			equal(data.span, bytes.extracting(4..<8))
		case .echoReply(let header):
			precondition(type == 0 && code == 0)
			echo(header, bytes)
		case .echoRequest(let header):
			precondition(type == 8 && code == 0)
			echo(header, bytes)
		case .destinationUnreachable(let reason):
			precondition(type == 3)
			switch reason {
			case .network: precondition(code == 0)
			case .host: precondition(code == 1)
			case .protocolUnreachable: precondition(code == 2)
			case .port: precondition(code == 3)
			case .fragmentationNeeded(let mtu): precondition(code == 4 && mtu == word(bytes, 6))
			case .sourceRouteFailed: precondition(code == 5)
			case .networkUnknown: precondition(code == 6)
			case .hostUnknown: precondition(code == 7)
			case .isolated: precondition(code == 8)
			case .networkProhibited: precondition(code == 9)
			case .hostProhibited: precondition(code == 10)
			case .tosNetwork: precondition(code == 11)
			case .tosHost: precondition(code == 12)
			case .filterProhibited: precondition(code == 13)
			case .hostPrecedenceViolation: precondition(code == 14)
			case .precedenceCutoff: precondition(code == 15)
			}
		case .redirect(let actualCode, let gateway):
			precondition(type == 5 && actualCode.rawValue == code)
			equal(gateway.span, bytes.extracting(4..<8))
		case .timeExceeded(let actualCode):
			precondition(type == 11 && actualCode.rawValue == code)
		case .parameterProblem(let reason):
			precondition(type == 12)
			switch reason {
			case .pointerIndicatesError(let pointer): precondition(code == 0 && pointer == bytes[4])
			case .missingRequiredOption: precondition(code == 1)
			case .badLength: precondition(code == 2)
			}
		case .timestampRequest(let header), .timestampReply(let header):
			if case .timestampRequest = value {
				precondition(type == 13)
			} else {
				precondition(type == 14)
			}
			precondition(code == 0 && bytes.count == 20)
			precondition(header.id == word(bytes, 4) && header.sequence == word(bytes, 6))
			precondition(header.originate == dword(bytes, 8))
			precondition(header.receive == dword(bytes, 12))
			precondition(header.transmit == dword(bytes, 16))
		}
	}

	private static func check(
		_ value: ICMPv6Type,
		_ bytes: Span<UInt8>
	) {
		let type = bytes[0]
		let code = bytes[1]
		switch value {
		case .unknown(let actualType, let actualCode, let data):
			let known =
				((type == 2 || type == 128 || type == 129 || type == 135 || type == 136) && code == 0)
				|| (type == 1 && code <= 6) || (type == 3 && code <= 1) || (type == 4 && code <= 10)
			precondition(!known && actualType == type && actualCode == code)
			equal(data.span, bytes.extracting(4..<8))
		case .destinationUnreachable(let actualCode):
			precondition(type == 1 && actualCode.rawValue == code)
		case .packetTooBig(let mtu):
			precondition(type == 2 && code == 0 && mtu == dword(bytes, 4))
		case .timeExceeded(let actualCode):
			precondition(type == 3 && actualCode.rawValue == code)
		case .parameterProblem(let actualCode, let pointer):
			precondition(type == 4 && actualCode.rawValue == code && pointer == dword(bytes, 4))
		case .echoRequest(let header):
			precondition(type == 128 && code == 0)
			echo(header, bytes)
		case .echoReply(let header):
			precondition(type == 129 && code == 0)
			echo(header, bytes)
		case .neighborSolicitation:
			precondition(type == 135 && code == 0)
		case .neighborAdvertisement(let router, let solicited, let override):
			precondition(type == 136 && code == 0)
			precondition(router == (bytes[4] & 128 != 0))
			precondition(solicited == (bytes[4] & 64 != 0))
			precondition(override == (bytes[4] & 32 != 0))
		}
	}
}
