// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tailscale
import Testing

// Swift acceptance of ts_keys::PersistState/Export and root Config storage at
// 0d41a6ff725c00c1b16c2f883e61f464243effc9; those paths have no Rust unit tests.
@Suite("Public custom identity storage")
struct NodeIdentityExportTests {
	@Test("An application-owned byte store preserves all persistent keys")
	func roundTrip() throws {
		let original = NodeIdentity()
		var bytes = try original.export()
		let restored = try NodeIdentity(serialized: bytes.span)
		#expect(restored.machinePublicKey == original.machinePublicKey)
		#expect(restored.nodePublicKey == original.nodePublicKey)
		#expect(restored.networkLockPublicKey == original.networkLockPublicKey)
		#expect(try restored.export() == bytes)
		bytes[0] = 0
		#expect(try restored.export() == original.export())
		#expect(restored.debugDescription == "NodeIdentity([redacted])")
		let text = try String(decoding: restored.export(), as: UTF8.self)
		#expect(!text.contains("disco"))
		#expect(!text.contains("auth"))
	}

	@Test("Import retains Go's network-lock public half instead of Rust's X25519 interpretation")
	func goNetworkLock() throws {
		let text = """
			{"key_state":{"machine_key":"privkey:\(String(repeating: "12", count: 32))",
			"node_key":"privkey:\(String(repeating: "34", count: 32))",
			"network_lock_key":"nlpriv:\(String(repeating: "ab", count: 32))\(String(repeating: "cd", count: 32))"}}
			"""
		let identity = try NodeIdentity(serialized: Array(text.utf8).span)
		#expect(identity.networkLockPublicKey == "nlpub:" + String(repeating: "cd", count: 32))
		#expect(try String(decoding: identity.export(), as: UTF8.self).contains(String(repeating: "ab", count: 32)))
	}

	@Test("Invalid input reports a redacted typed error", arguments: ["", "{}", "private-synthetic-secret"])
	func invalid(_ text: String) {
		do throws(NodeError) {
			let identity = try NodeIdentity(serialized: Array(text.utf8).span)
			_ = consume identity
			Issue.record("Invalid identity accepted")
		} catch {
			#expect(error == .identityRead)
		}
	}
}
