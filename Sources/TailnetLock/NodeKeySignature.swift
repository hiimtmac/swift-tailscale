// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CBOR
package import Keys

// Go v1.106.3 `tka/sig.go`.

/// A signature that authorizes a node key on a locked tailnet.
package struct NodeKeySignature: Sendable, Equatable {
	package enum Kind {
		package static let direct: UInt8 = 1
		package static let rotation: UInt8 = 2
		package static let credential: UInt8 = 3
	}

	private indirect enum Nested: Sendable, Equatable {
		case signature(NodeKeySignature)
	}

	package var kind: UInt8
	/// The authorized node key in Go's binary form, or nil for a credential.
	package var publicKey: [UInt8]?
	package var keyID: [UInt8]?
	package var signature: [UInt8]?
	package var wrappingPublicKey: [UInt8]?
	private var nestedStorage: Nested?

	package var nested: NodeKeySignature? {
		get { if case .signature(let value) = nestedStorage { value } else { nil } }
		set { nestedStorage = newValue.map(Nested.signature) }
	}

	package init(
		kind: UInt8,
		publicKey: [UInt8]? = nil,
		keyID: [UInt8]? = nil,
		signature: [UInt8]? = nil,
		nested: NodeKeySignature? = nil,
		wrappingPublicKey: [UInt8]? = nil
	) {
		self.kind = kind
		self.publicKey = publicKey
		self.keyID = keyID
		self.signature = signature
		self.wrappingPublicKey = wrappingPublicKey
		nestedStorage = nested.map(Nested.signature)
	}

	package init(serialized: Span<UInt8>) throws(TailnetLockError) {
		try self.init(CBORItem(lockMessage: serialized))
	}

	private init(_ value: CBORItem) throws(TailnetLockError) {
		let fields = try value.fields()
		kind = try fields[1]?.integer() ?? 0
		publicKey = try fields[2]?.byteString()
		keyID = try fields[3]?.byteString()
		signature = try fields[4]?.byteString()
		if let value = fields[5], !value.isNull { nestedStorage = .signature(try Self(value)) }
		wrappingPublicKey = try fields[6]?.byteString()
	}

	package func serialized() -> [UInt8] {
		var writer = CBOREncoder()
		write(to: &writer, includingSignature: true)
		return writer.bytes
	}

	private func write(
		to writer: inout CBOREncoder,
		includingSignature: Bool
	) {
		var fields = CBORStructWriter()
		fields.field(1) { $0.unsigned(UInt64(kind)) }
		fields.nonempty(2, publicKey)
		fields.nonempty(3, keyID)
		if includingSignature { fields.nonempty(4, signature) }
		if let nested { fields.field(5) { nested.write(to: &$0, includingSignature: true) } }
		fields.nonempty(6, wrappingPublicKey)
		fields.write(to: &writer)
	}

	/// The digest this signature covers: everything except its own signature bytes.
	package var signatureDigest: AUMHash {
		var writer = CBOREncoder()
		write(to: &writer, includingSignature: false)
		return AUMHash(hashing: writer.bytes)
	}

	/// The key that must sign a rotation wrapping this signature.
	var wrappingKey: [UInt8]? {
		if let wrappingPublicKey, !wrappingPublicKey.isEmpty { return wrappingPublicKey }
		return kind == Kind.rotation ? nested?.wrappingKey : nil
	}

	/// The trusted key at the root of this signature.
	var authorizingKeyID: [UInt8] {
		get throws(TailnetLockError) {
			switch kind {
			case Kind.direct, Kind.credential:
				guard let keyID, !keyID.isEmpty else { throw .malformedSignature("no key ID") }
				return keyID
			case Kind.rotation:
				guard let nested else { throw .malformedSignature("no nested signature") }
				return try nested.authorizingKeyID
			default: throw .malformedSignature("unknown kind")
			}
		}
	}

	/// Checks the chain from `nodeKey` down to `trusted`. A nested credential
	/// certifies a wrapping key instead of a node key.
	func verify(
		nodeKey: [UInt8],
		trusted: LockKey
	) throws(TailnetLockError) {
		if kind != Kind.credential {
			guard publicKey ?? [] == nodeKey else { throw .wrongNodeKey }
		}
		switch kind {
		case Kind.rotation:
			guard let nested else { throw .malformedSignature("no nested signature") }
			guard let wrappingKey = nested.wrappingKey else {
				throw .malformedSignature("no rotation key")
			}
			try Ed25519Verification.verify(
				signature,
				digest: signatureDigest,
				publicKey: wrappingKey
			)
			if nested.kind != Kind.credential {
				_ = try Self.nodeKey(binary: nested.publicKey ?? [])
			}
			try nested.verify(nodeKey: nested.publicKey ?? [], trusted: trusted)
		case Kind.direct, Kind.credential:
			guard nested == nil else { throw .malformedSignature("unexpected nested signature") }
			try trusted.verify(signature, digest: signatureDigest)
		default: throw .malformedSignature("unknown kind")
		}
	}

	/// Go's binary node key: the prefix `np`, then the 32 key bytes.
	package static func binary(_ nodeKey: NodePublicKey) -> [UInt8] {
		let bytes = nodeKey.copyBytes()
		return Array("np".utf8) + (0..<32).map { bytes[$0] }
	}

	private static func nodeKey(binary: [UInt8]) throws(TailnetLockError) -> NodePublicKey {
		guard binary.count == 34, binary.starts(with: "np".utf8) else {
			throw .malformedSignature("nested node key")
		}
		return NodePublicKey(bytes: InlineArray { binary[$0 + 2] })
	}

	/// What a verified rotation signature says about earlier node keys.
	package struct Rotation: Sendable, Equatable {
		/// Replaced node keys, newest first.
		package var previousNodeKeys: [NodePublicKey]
		package var initial: NodeKeySignature
	}

	var rotation: Rotation? {
		get throws(TailnetLockError) {
			guard kind == Kind.rotation, var current = nested else { return nil }
			var previous: [NodePublicKey] = []
			while true {
				if let bytes = current.publicKey, !bytes.isEmpty {
					previous.append(try Self.nodeKey(binary: bytes))
				}
				guard current.kind == Kind.rotation, let next = current.nested else { break }
				current = next
			}
			return Rotation(previousNodeKeys: previous, initial: current)
		}
	}
}
