// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CBOR

// Go v1.106.3 `tka/aum.go`.

/// An Authority Update Message: one signed link in the chain that defines which
/// keys the tailnet trusts.
package struct AUM: Sendable, Equatable {
	/// Message kinds are open: unknown ones are accepted and change nothing.
	package struct Kind: RawRepresentable, Sendable, Equatable {
		package let rawValue: UInt8

		package init(rawValue: UInt8) {
			self.rawValue = rawValue
		}

		package static let invalid = Self(rawValue: 0)
		package static let addKey = Self(rawValue: 1)
		package static let removeKey = Self(rawValue: 2)
		package static let noOp = Self(rawValue: 3)
		package static let updateKey = Self(rawValue: 4)
		package static let checkpoint = Self(rawValue: 5)
	}

	package struct Signature: Sendable, Equatable {
		package var keyID: [UInt8]?
		package var signature: [UInt8]?

		package init(
			keyID: [UInt8]?,
			signature: [UInt8]?
		) {
			self.keyID = keyID
			self.signature = signature
		}
	}

	package var kind: Kind
	package var previousHash: [UInt8]?
	package var key: LockKey?
	package var keyID: [UInt8]?
	package var state: LockState?
	package var votes: UInt64?
	package var meta: [[UInt8]: String]?
	package var signatures: [Signature]

	package init(
		kind: Kind,
		previousHash: [UInt8]? = nil,
		key: LockKey? = nil,
		keyID: [UInt8]? = nil,
		state: LockState? = nil,
		votes: UInt64? = nil,
		meta: [[UInt8]: String]? = nil,
		signatures: [Signature] = []
	) {
		self.kind = kind
		self.previousHash = previousHash
		self.key = key
		self.keyID = keyID
		self.state = state
		self.votes = votes
		self.meta = meta
		self.signatures = signatures
	}

	package init(serialized: Span<UInt8>) throws(TailnetLockError) {
		let fields = try CBORItem(lockMessage: serialized).fields()
		kind = Kind(rawValue: try fields[1]?.integer() ?? 0)
		previousHash = try fields[2]?.byteString()
		if let value = fields[3], !value.isNull { key = try LockKey(value) }
		keyID = try fields[4]?.byteString()
		if let value = fields[5], !value.isNull { state = try LockState(value) }
		if let value = fields[6], !value.isNull { votes = try value.integer() }
		meta = try fields[7]?.stringMap()
		signatures = []
		for value in try fields[23]?.elements() ?? [] {
			let fields = try value.fields()
			signatures.append(
				Signature(
					keyID: try fields[1]?.byteString(),
					signature: try fields[2]?.byteString()
				)
			)
		}
	}

	package func serialized() -> [UInt8] {
		serialized(includingSignatures: true)
	}

	private func serialized(includingSignatures: Bool) -> [UInt8] {
		var fields = CBORStructWriter()
		fields.field(1) { $0.unsigned(UInt64(kind.rawValue)) }
		fields.field(2) { $0.byteString(previousHash) }
		if let key { fields.field(3) { key.write(to: &$0) } }
		fields.nonempty(4, keyID)
		if let state { fields.field(5) { state.write(to: &$0) } }
		if let votes { fields.field(6) { $0.unsigned(votes) } }
		if let meta, !meta.isEmpty { fields.field(7) { $0.stringMap(meta) } }
		if includingSignatures, !signatures.isEmpty {
			fields.field(23) { writer in
				writer.array(count: signatures.count)
				for signature in signatures {
					var fields = CBORStructWriter()
					fields.field(1) { $0.byteString(signature.keyID) }
					fields.field(2) { $0.byteString(signature.signature) }
					fields.write(to: &writer)
				}
			}
		}
		var writer = CBOREncoder()
		fields.write(to: &writer)
		return writer.bytes
	}

	package var hash: AUMHash { AUMHash(hashing: serialized()) }

	/// The digest that signatures cover: the message without its signatures.
	package var signatureDigest: AUMHash {
		AUMHash(hashing: serialized(includingSignatures: false))
	}

	/// The parent's hash, or nil for a genesis message. A nonempty hash of the wrong
	/// length names no stored message.
	package var parent: AUMHash? {
		get throws(TailnetLockError) {
			guard let previousHash, !previousHash.isEmpty else { return nil }
			guard let hash = AUMHash(bytes: previousHash) else { throw .parentMismatch }
			return hash
		}
	}

	package func validate() throws(TailnetLockError) {
		try key?.validate()
		guard previousHash.map({ !$0.isEmpty }) ?? true else {
			throw .invalidMessage("absent parent must be null")
		}
		for signature in signatures {
			guard signature.keyID?.count == 32, signature.signature?.count == 64 else {
				throw .invalidMessage("malformed signature")
			}
		}
		try state?.validateCheckpoint()
		switch kind {
		case .addKey:
			guard key != nil, keyID == nil, state == nil, votes == nil, meta == nil else {
				throw .invalidMessage("add-key takes only a key")
			}
		case .removeKey:
			guard keyID.map({ !$0.isEmpty }) ?? false, key == nil, state == nil, votes == nil,
				meta == nil
			else { throw .invalidMessage("remove-key takes only a key ID") }
		case .updateKey:
			guard keyID.map({ !$0.isEmpty }) ?? false, votes != nil || meta != nil, key == nil,
				state == nil
			else { throw .invalidMessage("update-key takes a key ID with votes or metadata") }
		case .checkpoint:
			guard state != nil, keyID == nil, key == nil, votes == nil, meta == nil else {
				throw .invalidMessage("checkpoint takes only a state")
			}
		default: break
		}
	}

	/// The total votes of the distinct trusted keys that signed this message.
	package func weight(in state: LockState) -> UInt64 {
		var seen: Set<[UInt8]> = []
		var weight: UInt64 = 0
		for signature in signatures {
			guard let id = signature.keyID, seen.insert(id).inserted else { continue }
			// A key that is no longer trusted contributes nothing.
			if let key = try? state.key(id: id) { weight &+= key.votes }
		}
		return weight
	}

	/// Verifies the message against the state it extends; see Go's `aumVerify`.
	func verify(
		in state: LockState,
		isGenesis: Bool = false
	) throws(TailnetLockError) {
		try validate()
		if !isGenesis {
			guard let parent = try parent, parent == state.lastHash else { throw .parentMismatch }
		}
		guard !signatures.isEmpty else { throw .unsigned }
		let digest = signatureDigest
		for signature in signatures {
			try state.key(id: signature.keyID ?? []).verify(signature.signature, digest: digest)
		}
		if kind == .removeKey, state.keys?.count == 1, try state.keys?[0].id == keyID {
			throw .lastKey
		}
	}
}
