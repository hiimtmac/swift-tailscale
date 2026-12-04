// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Disco
import Keys
import Testing

@Suite("Disco pinned Go/Rust wire fixtures")
struct DiscoDifferentialTests {
	@Test("917 cases, including all 401 documented receive differences")
	func references() throws {
		var count = 0
		var differences = 0
		for line in discoReferenceCases.split(separator: "\n") {
			let columns = line.split(separator: "|", omittingEmptySubsequences: false)
			let bytes = discoHexBytes(columns[0])
			for alignment in 0..<8 {
				let input = [UInt8](repeating: 255, count: alignment) + bytes
				#expect(summary(input.span.extracting(alignment...)) == columns[1])
			}
			if columns[1] != columns[2] { differences += 1 }
			count += 1
		}
		#expect(count == 917)
		#expect(differences == 401)
	}

	private func summary(_ bytes: Span<UInt8>) -> String {
		do {
			let message = try Plaintext(bytes)
			switch message.type {
			case .ping:
				let ping = try message.ping()
				return
					"ping,\(discoHex(ping.transactionID.span)),\(discoHex(ping.nodeKey.bytes)),\(ping.padding.count)"
			case .pong:
				let pong = try message.pong()
				return
					"pong,\(discoHex(pong.transactionID.span)),\(discoHex(pong.source.addressV6.span)),\(pong.source.port)"
			case .callMeMaybe:
				let cmm = try message.callMeMaybe()
				var result = "cmm,"
				for i in 0..<cmm.count {
					let endpoint = cmm[i]
					result += discoHex(endpoint.addressV6.span)
					let port: InlineArray<2, UInt8> = [
						UInt8(endpoint.port >> 8), UInt8(truncatingIfNeeded: endpoint.port),
					]
					result += discoHex(port.span)
				}
				return result
			default: return "error"
			}
		} catch {
			return "error"
		}
	}
}

func discoHex(_ bytes: Span<UInt8>) -> String {
	var result = ""
	for byteIndex in bytes.indices {
		let byte = bytes[byteIndex]
		let text = String(byte, radix: 16)
		result += text.count == 1 ? "0" + text : text
	}
	return result
}

func discoHexBytes(_ text: Substring) -> [UInt8] {
	let chars = Array(text.utf8)
	return stride(from: 0, to: chars.count, by: 2).map {
		UInt8(String(decoding: chars[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
	}
}

func discoArray(_ bytes: Span<UInt8>) -> [UInt8] {
	var result = [UInt8]()
	for index in bytes.indices {
		let byte = bytes[index]
		result.append(byte)
	}
	return result
}
