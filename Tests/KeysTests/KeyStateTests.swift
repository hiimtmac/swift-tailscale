// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Testing

@Suite("Keys::key_pairs_and_state")
struct KeyStateTests {
	@Test("key_pair_caches_public_and_preserves_private_export")
	func pair() throws {
		let privateKey = try NodePrivateKey(text: "privkey:" + RFC7748.alicePrivate)
		let pair = NodeKeyPair(privateKey: privateKey)
		#expect(pair.publicKey.description == "nodekey:" + RFC7748.alicePublic)
		#expect(pair.export().text == "privkey:" + RFC7748.alicePrivate)
		let restored = try NodeKeyPair(text: pair.export().text)
		let clone = restored.clone()
		#expect(clone.publicKey == pair.publicKey)
		let equal = clone.privateKey == pair.privateKey
		#expect(equal)
		#expect(!pair.debugDescription.contains(RFC7748.alicePrivate))
	}

	@Test("network_lock_pair_preserves_Go_inconsistent_public_half")
	func networkLock() throws {
		for fixture in GoNetworkLock.cases {
			let pair = try NetworkLockKeyPair(text: "nlpriv:" + fixture.privateHex)
			#expect(pair.publicKey.description == "nlpub:" + fixture.publicHex)
			#expect(pair.export().text == "nlpriv:" + fixture.privateHex)
			let clone = pair.clone()
			#expect(clone.publicKey == pair.publicKey)
		}
	}

	@Test("persist_restore_retains_device_keys_and_rotates_discovery_key")
	func restore() {
		let original = NodeState()
		let saved = PersistState(node: original)
		let restored = NodeState(persisted: saved)
		let again = NodeState(persisted: saved)
		#expect(restored.nodeKeys.publicKey == original.nodeKeys.publicKey)
		#expect(restored.machineKeys.publicKey == original.machineKeys.publicKey)
		#expect(restored.networkLockKeys.publicKey == original.networkLockKeys.publicKey)
		#expect(restored.discoKeys.publicKey != original.discoKeys.publicKey)
		#expect(again.discoKeys.publicKey != restored.discoKeys.publicKey)
		#expect(saved.nodeKey.text == original.nodeKeys.export().text)
		#expect(saved.machineKey.text == original.machineKeys.export().text)
		#expect(saved.networkLockKey.text == original.networkLockKeys.export().text)
		#expect(!saved.debugDescription.contains(original.nodeKeys.export().text))
		#expect(original.debugDescription.contains(original.nodeKeys.publicKey.description))
	}

	@Test("explicit_clones_and_default_persisted_state_are_usable_after_source_destruction")
	func clones() {
		func snapshot() -> PersistState {
			PersistState().clone()
		}

		func runtime() -> NodeState {
			NodeState().clone()
		}

		let saved = snapshot()
		let restored = NodeState(persisted: saved)
		let imported = saved.nodeKey.importKey()
		#expect(restored.nodeKeys.publicKey == imported.publicKey)
		let node = runtime()
		let clone = node.clone()
		#expect(clone.discoKeys.publicKey == node.discoKeys.publicKey)
		#expect(clone.machineKeys.publicKey == node.machineKeys.publicKey)
		#expect(clone.nodeKeys.publicKey == node.nodeKeys.publicKey)
		#expect(clone.networkLockKeys.publicKey == node.networkLockKeys.publicKey)
	}
}
