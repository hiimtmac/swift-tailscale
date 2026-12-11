// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Wire

func compareICMPReference(
	_ corpus: String,
	version: Int
) throws {
	let cases = corpus.split(separator: "\n")
	#expect(cases.count == 8192)
	for (index, line) in cases.enumerated() {
		let parts = line.split(separator: "|", omittingEmptySubsequences: false)
		try #require(parts.count == 2)
		let bytes = try parts[0].split(separator: ",").map { try #require(UInt8($0)) }
		let expected = try parts[1].split(separator: ",").map { try #require(Int($0)) }
		for padding in 0...1 {
			let storage = Array(repeating: UInt8(0xff), count: padding) + bytes + [0xfe]
			let input = storage.span.extracting(padding..<(storage.count - 1))
			let actual: [Int]
			if version == 4 {
				do {
					let view = try ICMPv4View(input)
					let (known, header) = encoded(view.icmpType, checksum: view.checksum)
					actual = [0, view.headerLength, view.payload.count, known] + header.map { Int($0) }
					let identical = view.bytes.isIdentical(to: input)
					let payload = view.payload.isIdentical(to: input.extracting(view.headerLength...))
					#expect(identical && payload)
				} catch {
					switch error {
					case .truncated(let required, let actualCount): actual = [1, required, actualCount]
					case .timestampLength(let type, let actualCount):
						#expect(type == bytes[0])
						actual = [2, 20, actualCount]
					}
				}
			} else {
				do {
					let view = try ICMPv6View(input)
					let (known, header) = encoded(view.icmpType, checksum: view.checksum)
					actual = [0, view.headerLength, view.payload.count, known] + header.map { Int($0) }
					let identical = view.bytes.isIdentical(to: input)
					let payload = view.payload.isIdentical(to: input.extracting(8...))
					#expect(identical && payload)
				} catch {
					switch error {
					case .truncated(let required, let actualCount): actual = [1, required, actualCount]
					case .tooLong:
						Issue.record("Unexpected size error")
						continue
					}
				}
			}
			#expect(actual == expected, "ICMPv\(version) Rust case \(index), padding \(padding)")
		}
	}
}

// Test-only owned header projection. Rust's header() canonicalizes unused bytes;
// this checks semantic associated values, not just echoing the original input.
private func word(_ value: UInt16) -> [UInt8] {
	[UInt8(value >> 8), UInt8(truncatingIfNeeded: value)]
}

private func word(_ value: UInt32) -> [UInt8] {
	[
		UInt8(value >> 24), UInt8(truncatingIfNeeded: value >> 16),
		UInt8(truncatingIfNeeded: value >> 8), UInt8(truncatingIfNeeded: value),
	]
}

private func array(_ value: InlineArray<4, UInt8>) -> [UInt8] {
	[value[0], value[1], value[2], value[3]]
}

private func echo(_ value: ICMPEchoHeader) -> [UInt8] {
	word(value.id) + word(value.sequence)
}

private func timestamp(_ value: ICMPv4Timestamp) -> [UInt8] {
	word(value.id) + word(value.sequence) + word(value.originate)
		+ word(value.receive) + word(value.transmit)
}

private func encoded(
	_ value: ICMPv4Type,
	checksum: UInt16
) -> (Int, [UInt8]) {
	var known = 1
	let type: UInt8
	let code: UInt8
	var data: [UInt8] = [0, 0, 0, 0]
	switch value {
	case .unknown(let t, let c, let bytes):
		known = 0
		type = t
		code = c
		data = array(bytes)
	case .echoReply(let header):
		type = 0
		code = 0
		data = echo(header)
	case .echoRequest(let header):
		type = 8
		code = 0
		data = echo(header)
	case .destinationUnreachable(let reason):
		type = 3
		switch reason {
		case .network: code = 0
		case .host: code = 1
		case .protocolUnreachable: code = 2
		case .port: code = 3
		case .fragmentationNeeded(let mtu):
			code = 4
			data = [0, 0] + word(mtu)
		case .sourceRouteFailed: code = 5
		case .networkUnknown: code = 6
		case .hostUnknown: code = 7
		case .isolated: code = 8
		case .networkProhibited: code = 9
		case .hostProhibited: code = 10
		case .tosNetwork: code = 11
		case .tosHost: code = 12
		case .filterProhibited: code = 13
		case .hostPrecedenceViolation: code = 14
		case .precedenceCutoff: code = 15
		}
	case .redirect(let reason, let gateway):
		type = 5
		code = reason.rawValue
		data = array(gateway)
	case .timeExceeded(let reason):
		type = 11
		code = reason.rawValue
	case .parameterProblem(let reason):
		type = 12
		switch reason {
		case .pointerIndicatesError(let pointer):
			code = 0
			data[0] = pointer
		case .missingRequiredOption: code = 1
		case .badLength: code = 2
		}
	case .timestampRequest(let header):
		type = 13
		code = 0
		data = timestamp(header)
	case .timestampReply(let header):
		type = 14
		code = 0
		data = timestamp(header)
	}
	return (known, [type, code] + word(checksum) + data)
}

private func encoded(
	_ value: ICMPv6Type,
	checksum: UInt16
) -> (Int, [UInt8]) {
	var known = 1
	let type: UInt8
	let code: UInt8
	var data: [UInt8] = [0, 0, 0, 0]
	switch value {
	case .unknown(let t, let c, let bytes):
		known = 0
		type = t
		code = c
		data = array(bytes)
	case .destinationUnreachable(let reason):
		type = 1
		code = reason.rawValue
	case .packetTooBig(let mtu):
		type = 2
		code = 0
		data = word(mtu)
	case .timeExceeded(let reason):
		type = 3
		code = reason.rawValue
	case .parameterProblem(let reason, let pointer):
		type = 4
		code = reason.rawValue
		data = word(pointer)
	case .echoRequest(let header):
		type = 128
		code = 0
		data = echo(header)
	case .echoReply(let header):
		type = 129
		code = 0
		data = echo(header)
	case .neighborSolicitation:
		type = 135
		code = 0
	case .neighborAdvertisement(let router, let solicited, let override):
		type = 136
		code = 0
		data[0] = (router ? 128 : 0) | (solicited ? 64 : 0) | (override ? 32 : 0)
	}
	return (known, [type, code] + word(checksum) + data)
}
