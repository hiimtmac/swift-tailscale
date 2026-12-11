// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Testing

@testable import Tailcat

/// Rows of a pinned Go Tailcat fixture (`scripts/references/fixtures.py write tailcat`).
func fixtureRows(_ text: String) -> [[Substring]] {
	text.split(separator: "\n").map { $0.split(separator: "|", omittingEmptySubsequences: false) }
}

func hexBytes(_ text: Substring) -> [UInt8] {
	let digits = Array(text.utf8)
	return stride(from: 0, to: digits.count, by: 2).map {
		UInt8(String(decoding: digits[$0..<$0 + 2], as: UTF8.self), radix: 16)!
	}
}

func hex(_ bytes: some Sequence<UInt8>) -> String {
	bytes.map { ($0 < 16 ? "0" : "") + String($0, radix: 16) }.joined()
}

func hex(_ bytes: Span<UInt8>) -> String {
	hex((0..<bytes.count).map { bytes[$0] })
}

func hexText(_ text: String) -> String {
	hex(text.utf8)
}

extension ConnectionInfo {
	/// The stable rendering Validation/Interop/TailcatReference prints for Go's ConnInfo.
	var referenceDescription: String {
		var text =
			"p=\(hex(serverPublicKey.bytes)),k=\(hex(serverDiscoPublicKey.bytes)),q=\(hex(presharedKey.bytes.span)),i=\(regionID)"
		if hybrid { text += ",y=1" }
		for region in regions {
			text += "/R:i=\(region.regionID),c=\(hexText(region.regionCode)),m=\(hexText(region.regionName))"
			for node in region.nodes {
				text +=
					"/N:n=\(hexText(node.name)),i=\(node.regionID),h=\(hexText(node.hostName)),t=\(hexText(node.certName))"
					+ ",4=\(hexText(node.ipv4)),6=\(hexText(node.ipv6)),s=\(node.stunPort),d=\(node.derpPort)"
					+ ",x=\(node.insecureForTests ? 1 : 0)"
			}
		}
		return text
	}
}

@Suite("Go Tailcat e00cdde reference cases")
struct ReferenceCaseTests {
	@Test("ParseAddr results and re-encoding match Go")
	func addresses() {
		let rows = fixtureRows(addressCases)
		#expect(rows.count > 2000)
		var mismatches: [String] = []
		for row in rows {
			let input = String(decoding: hexBytes(row[0]), as: UTF8.self)
			let actual: String
			do {
				let info = try ConnectionInfo(parsing: Address(text: input))
				actual = "ok;\(info.referenceDescription);\(info.address.text)"
			} catch {
				actual = "err"
			}
			if actual != row[1] {
				mismatches.append("\(input)\n  go:    \(row[1])\n  swift: \(actual)")
			}
		}
		#expect(mismatches.isEmpty, "\(mismatches.count) mismatches:\n\(mismatches.prefix(10).joined(separator: "\n"))")
	}

	@Test("node public and derived disco keys match Go")
	func keys() throws {
		let rows = fixtureRows(keyCases)
		#expect(rows.count == 19)
		for row in rows {
			let raw = hexBytes(row[0])
			let key = try NodePrivateKey(bytes: InlineArray { raw[$0] })
			let node = hex(key.publicKey.bytes)
			let disco = hex(key.tailcatDiscoKey().publicKey.bytes)
			#expect(node == row[1])
			#expect(disco == row[2])
		}
	}

	@Test("meow packet classification matches Go")
	func meow() {
		let rows = fixtureRows(meowCases)
		#expect(rows.count == 15)
		for row in rows {
			let packet = hexBytes(row[0])
			let parsed = MeowPacket(packet.span)
			let ping: String
			if case .ping(let node, let disco) = parsed {
				ping = "\(hex(node.bytes));\(hex(disco.bytes))"
			} else {
				ping = "err"
			}
			let magic = MeowPacket.hasMagic(packet.span)
			#expect(String(magic) == row[1], "\(row[0])")
			#expect(String(parsed == .pong) == row[2], "\(row[0])")
			#expect(ping == row[3], "\(row[0])")
		}
	}

	@Test("pre-shared key text matches Go")
	func presharedKeyText() {
		let rows = fixtureRows(presharedKeyTextCases)
		#expect(rows.count == 11)
		for row in rows {
			let key = PresharedKey(text: String(decoding: hexBytes(row[0]), as: UTF8.self))
			#expect((key.map { hex($0.bytes.span) } ?? "err") == row[1], "\(row[0])")
		}
	}
}
