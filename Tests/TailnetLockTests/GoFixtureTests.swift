// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Expected results come from Go v1.106.3; see scripts/tailnet-lock/go-fixtures.
import CryptoPrimitives
import Keys
import TailnetLock
import Testing

enum GoFixtures {
	/// The space-separated fields of every line of one kind, without the kind.
	static func cases(_ kind: String) -> [[String]] {
		FixtureResource.text("GoReferenceCases/TailnetLock").split(separator: "\n")
			.map { $0.split(separator: " ").map(String.init) }
			.filter { $0[0] == kind }
			.map { Array($0.dropFirst()) }
	}

	static func bytes(_ hex: String) -> [UInt8] {
		if hex == "-" { return [] }
		let digits = Array(hex.utf8).map { $0 < 58 ? $0 - 48 : $0 - 87 }
		return stride(from: 0, to: digits.count, by: 2).map { digits[$0] << 4 | digits[$0 + 1] }
	}

	static func hex(_ bytes: [UInt8]) -> String {
		if bytes.isEmpty { return "-" }
		let digits = Array("0123456789abcdef")
		return String(bytes.flatMap { [digits[Int($0 >> 4)], digits[Int($0 & 15)]] })
	}

	static func nodeKey(_ hex: String) -> NodePublicKey {
		let bytes = bytes(hex)
		return NodePublicKey(bytes: InlineArray { bytes[$0] })
	}
}

@Suite("Tailnet Lock against Go")
struct GoFixtureTests {
	@Test("Messages decode, re-encode and validate as in Go")
	func messages() throws {
		let cases = GoFixtures.cases("aum")
		try #require(cases.count > 700)
		for fields in cases {
			let input = GoFixtures.bytes(fields[0])
			let result: [String]
			do {
				let update = try AUM(serialized: input.span)
				let isValid = (try? update.validate()) != nil
				result = [GoFixtures.hex(update.serialized()), isValid ? "valid" : "invalid"]
			} catch {
				result = ["error"]
			}
			#expect(result == Array(fields.dropFirst()), "input \(fields[0])")
		}
	}

	@Test("Node-key signatures decode, re-encode and hash as in Go")
	func signatures() throws {
		let cases = GoFixtures.cases("nks")
		try #require(cases.count > 200)
		for fields in cases {
			let input = GoFixtures.bytes(fields[0])
			let result: [String]
			do {
				let signature = try NodeKeySignature(serialized: input.span)
				result = [
					GoFixtures.hex(signature.serialized()),
					GoFixtures.hex(signature.signatureDigest.bytes),
				]
			} catch {
				result = ["error"]
			}
			#expect(result == Array(fields.dropFirst()), "input \(fields[0])")
		}
	}

	@Test("Node keys are authorized as in Go")
	func authorization() throws {
		let cases = GoFixtures.cases("authorize")
		try #require(cases.count > 15)
		for fields in cases {
			let genesis = try AUM(serialized: GoFixtures.bytes(fields[0]).span)
			let authority = try Authority(bootstrap: genesis)
			let signature = GoFixtures.bytes(fields[2])
			let result: [String]
			do {
				let rotation = try authority.authorize(
					GoFixtures.nodeKey(fields[1]),
					signature: signature.span
				)
				let details = rotation.map { rotation in
					let previous = rotation.previousNodeKeys.map { key in
						let bytes = key.copyBytes()
						return GoFixtures.hex((0..<32).map { bytes[$0] })
					}
					return "\(rotation.initial.kind):" + previous.joined(separator: ",")
				}
				result = ["ok", details ?? "-"]
			} catch {
				result = ["error"]
			}
			#expect(result == Array(fields.dropFirst(3)), "signature \(fields[2])")
		}
	}

	@Test("Update batches reach Go's head and keys")
	func chains() throws {
		let cases = GoFixtures.cases("inform")
		try #require(cases.count > 20)
		for fields in cases {
			let genesis = try AUM(serialized: GoFixtures.bytes(fields[1]).span)
			var authority = try Authority(bootstrap: genesis)
			let updates = try fields[2].split(separator: ",").map {
				try AUM(serialized: GoFixtures.bytes(String($0)).span)
			}
			let result: [String]
			do {
				try authority.inform(updates)
				let keys = (authority.state.keys ?? []).map {
					"\(GoFixtures.hex($0.publicKey ?? [])):\($0.votes)"
				}
				result = [authority.head.description, keys.joined(separator: ",")]
			} catch {
				result = ["error"]
				#expect(authority.head == genesis.hash, "a rejected batch must change nothing")
				#expect(authority.updates.count == 1)
			}
			#expect(result == Array(fields.dropFirst(3)), "case \(fields[0])")
			// Storage order must not affect the restored chain.
			for order in [authority.updates.values.map(\.self), authority.updates.values.reversed()] {
				let restored = try Authority(updates: order, lastAncestor: authority.oldestAncestor)
				#expect(restored.head == authority.head && restored.state == authority.state)
			}
			#expect(try AUMHash(text: authority.head.description) == authority.head)
		}
	}

	@Test("Argon2i matches Go")
	func argon2() throws {
		let cases = GoFixtures.cases("argon")
		try #require(cases.count == 5)
		for fields in cases {
			let output = Argon2i.hash(
				password: GoFixtures.bytes(fields[4]),
				salt: GoFixtures.bytes(fields[5]),
				passes: try #require(Int(fields[0])),
				memoryKiB: try #require(Int(fields[1])),
				lanes: try #require(Int(fields[2])),
				outputLength: try #require(Int(fields[3]))
			)
			#expect(GoFixtures.hex(output) == fields[6], "parameters \(fields[..<4])")
		}
	}

	@Test("The disablement secret is checked with Go's parameters")
	func disablement() throws {
		let fields = try #require(GoFixtures.cases("kdf").first)
		let state = LockState(disablementValues: [nil, [1], GoFixtures.bytes(fields[1])])
		#expect(state.isValidDisablement(secret: GoFixtures.bytes(fields[0])))
	}
}
