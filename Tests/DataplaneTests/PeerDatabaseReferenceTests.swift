// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
@testable import DataplaneNative
import Keys
import Testing
import Transport

@testable import Control
@testable import Dataplane

@Suite("Peer database pinned Rust transcripts")
struct PeerDatabaseReferenceTests {
	@Test("Insert, replace, reverse removal and every secondary index match the Rust consumer")
	func transcript() throws {
		let inputs = try [0, 1].map { variant in
			try (0..<128).map { try PeerDatabaseReferenceTests.referencePeer($0, variant: variant) }
		}
		var database = PeerDatabase()
		for line in PeerIndexFixtures.text.split(separator: "\n") {
			let fields = line.split(separator: "|", omittingEmptySubsequences: false)
			let index = Int(fields[1])!
			if fields[0] == "d" {
				#expect(database.remove(.controlID(Int64(index)))?.id.rawValue == UInt32(fields[2])!)
				continue
			}
			let node = inputs[Int(fields[2])!][index]
			switch fields[0] {
			case "u": #expect(database.upsert(node).rawValue == UInt32(fields[3])!)
			case "q":
				let query: PeerIndex =
					switch fields[3] {
					case "key": .nodeKey(node.key)
					case "disco": .discoKey(node.discoKey)
					case "stable": .stableID(node.stableId)
					case "control": .controlID(node.id)
					case "name": .name(PeerNode(node).fqdn!)
					case "host": .name(PeerNode(node).hostname)
					case "v4": .address(node.addresses[0].ip.address)
					case "v6": .address(node.addresses[1].ip.address)
					default: preconditionFailure("Unknown reference index")
					}
				#expect(database.lookup(query)?.rawValue == UInt32(fields[4]), "\(line)")
			case "r":
				let found = database.peers(accepting: node.allowedIps![2].prefix).map(\.id.rawValue)
					.sorted()
				let expected = fields[3].split(separator: ",").map { UInt32($0)! }
				#expect(found == expected, "\(line)")
			default: Issue.record("Unknown reference operation: \(line)")
			}
		}
		#expect(database.indexCount == 0)
	}
}

extension PeerDatabaseReferenceTests {
	fileprivate static func referencePeer(
		_ index: Int,
		variant: Int
	) throws -> Control::Node {
		let number = index + variant * 128
		var node = Control::Node()
		node.id = Int64(index)
		node.stableId = "stable-\(index)"
		node.name = "host\(number).tail.ts.net."
		var key = InlineArray<32, UInt8>(repeating: 1)
		key[0] = UInt8(number)
		node.key = NodePublicKey(bytes: key)
		node.discoKey = DiscoPublicKey(bytes: key)
		node.addresses = try [
			IPPrefixText("100.64.0.\(number)/32"),
			IPPrefixText("fd7a::\(String(number + 1, radix: 16))/128"),
		]
		node.allowedIps = try node.addresses + [IPPrefixText("10.\(number).0.0/16")]
		return node
	}
}
