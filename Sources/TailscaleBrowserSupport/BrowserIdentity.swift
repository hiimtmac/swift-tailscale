// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import JSONSupport
import Keys
import Serialization
import SerializationJSON

// Versioned browser-specific storage, separate from the native KeyFile format.
// Only the deliberate persistence boundary materializes private key strings.
@JSONSerializable @JSONDeserializable
private struct BrowserStoredIdentity {
	let version: Int
	let machineKey: String
	let networkLockKey: String
	let nodeKey: String
}

enum BrowserIdentityError: Error {
	case invalidStoredIdentity
}

func decodeBrowserIdentity(_ text: String) throws(BrowserIdentityError) -> NodeState {
	do {
		guard !text.isEmpty, text.utf8.count <= 4096 else { throw BrowserIdentityError.invalidStoredIdentity }
		let utf8 = ContiguousUTF8(text)
		try GoJSONSyntax.validatePunctuation(utf8.utf8Span.span)
		let stored = try JSONDeserializer().deserialize(BrowserStoredIdentity.self, from: utf8.utf8Span)
		guard stored.version == 1 else { throw BrowserIdentityError.invalidStoredIdentity }
		let persisted = try PersistState(
			machineKey: Export<MachineKeyPair>(text: stored.machineKey),
			networkLockKey: Export<NetworkLockKeyPair>(text: stored.networkLockKey),
			nodeKey: Export<NodeKeyPair>(text: stored.nodeKey)
		)
		return NodeState(persisted: persisted)
	} catch {
		// Decoder/key diagnostics must not publish the private storage payload.
		throw .invalidStoredIdentity
	}
}

func browserIdentityJSON<T: JSONSerializable & ~Copyable>(
	_ value: borrowing T
) throws(BrowserIdentityError) -> String {
	do {
		let bytes: GrowableSerializationBytes = try JSONSerializer().serialize(value)
		return try String(copying: UTF8Span(validating: bytes.span))
	} catch {
		throw .invalidStoredIdentity
	}
}

struct BrowserIdentity: ~Copyable {
	let node: NodeState
	let created: Bool
}

// Swift owns key parsing, restore semantics and the bounded storage operation.
// Save must succeed before reporting a newly generated identity to the caller.
@MainActor
func loadBrowserIdentity(
	scope: String
) async throws(BrowserHostFailure) -> BrowserIdentity {
	do {
		let text = try BrowserCoreHost.provider.readIdentity(scope: scope)
		let created = text.isEmpty
		let node: NodeState
		if created {
			node = NodeState()
			let persisted = PersistState(node: node)
			let stored = BrowserStoredIdentity(
				version: 1,
				machineKey: persisted.machineKey.text,
				networkLockKey: persisted.networkLockKey.text,
				nodeKey: persisted.nodeKey.text
			)
			try BrowserCoreHost.provider.createIdentity(scope: scope, value: browserIdentityJSON(stored))
		} else {
			node = try decodeBrowserIdentity(text)
		}
		return BrowserIdentity(node: node, created: created)
	} catch {
		throw BrowserHostFailure(message: "Browser identity could not be loaded or saved")
	}
}
