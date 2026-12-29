// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CBOR

// Go v1.106.3 `tka/key.go`.

/// A signing key trusted by the authority.
package struct LockKey: Sendable, Equatable {
	package static let ed25519: UInt8 = 1

	package var kind: UInt8
	/// The key's weight when choosing between forks.
	package var votes: UInt64
	package var publicKey: [UInt8]?
	/// Metadata keyed by UTF-8 bytes.
	package var meta: [[UInt8]: String]?

	package init(
		kind: UInt8 = Self.ed25519,
		votes: UInt64,
		publicKey: [UInt8]?,
		meta: [[UInt8]: String]? = nil
	) {
		self.kind = kind
		self.votes = votes
		self.publicKey = publicKey
		self.meta = meta
	}

	init(_ value: CBORItem) throws(TailnetLockError) {
		let fields = try value.fields()
		kind = try fields[1]?.integer() ?? 0
		votes = try fields[2]?.integer() ?? 0
		publicKey = try fields[3]?.byteString()
		meta = try fields[12]?.stringMap()
	}

	func write(to writer: inout CBOREncoder) {
		var fields = CBORStructWriter()
		fields.field(1) { $0.unsigned(UInt64(kind)) }
		fields.field(2) { $0.unsigned(votes) }
		fields.field(3) { $0.byteString(publicKey) }
		if let meta, !meta.isEmpty { fields.field(12) { $0.stringMap(meta) } }
		fields.write(to: &writer)
	}

	/// An Ed25519 key is its own identifier.
	package var id: [UInt8] {
		get throws(TailnetLockError) {
			guard kind == Self.ed25519 else { throw .unsupportedKeyKind(kind) }
			return publicKey ?? []
		}
	}

	func validate() throws(TailnetLockError) {
		guard votes <= 4096 else { throw .invalidMessage("excessive key weight") }
		guard votes != 0 else { throw .invalidMessage("key votes must be nonzero") }
		let metaBytes = (meta ?? [:]).reduce(0) { $0 + $1.key.count + $1.value.utf8.count }
		guard metaBytes <= 512 else { throw .invalidMessage("key metadata too big") }
		guard kind == Self.ed25519 else { throw .unsupportedKeyKind(kind) }
	}

	func verify(
		_ signature: [UInt8]?,
		digest: AUMHash
	) throws(TailnetLockError) {
		guard kind == Self.ed25519 else { throw .unsupportedKeyKind(kind) }
		try Ed25519Verification.verify(signature, digest: digest, publicKey: publicKey ?? [])
	}
}
