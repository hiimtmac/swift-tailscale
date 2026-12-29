// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

// Go v1.106.3 `tka/sig.go`: ResignNKS and SignByCredential.

extension NodeKeySignature {
	/// The most node keys that a chain can hold and still be wrapped once more
	/// within the 16-level nesting limit.
	private static let maximumWrappedKeys = 15

	/// Certifies a replacement node key by wrapping the signature of the old one.
	/// `key` is this node's network-lock key, which the original signature names.
	/// A signature that already covers `nodeKey` is returned unchanged.
	package static func resigning(
		_ old: [UInt8],
		for nodeKey: NodePublicKey,
		with key: borrowing NetworkLockPrivateKey
	) throws(TailnetLockError) -> [UInt8] {
		let signature = try Self(serialized: old.span)
		guard signature.publicKey != binary(nodeKey) else { return old }
		return try rotation(to: binary(nodeKey), wrapping: signature.trimmed(with: key), with: key)
			.serialized()
	}

	/// Certifies a node key with the delegated key of a pre-signed auth key.
	package static func signing(
		_ nodeKey: NodePublicKey,
		by credential: NodeKeySignature,
		with key: borrowing NetworkLockPrivateKey
	) throws(TailnetLockError) -> [UInt8] {
		guard credential.kind == Kind.credential else {
			throw .malformedSignature("not a credential")
		}
		return try rotation(to: binary(nodeKey), wrapping: credential, with: key).serialized()
	}

	private static func rotation(
		to publicKey: [UInt8]?,
		wrapping nested: NodeKeySignature,
		with key: borrowing NetworkLockPrivateKey
	) throws(TailnetLockError) -> NodeKeySignature {
		var result = Self(kind: Kind.rotation, publicKey: publicKey, nested: nested)
		do {
			result.signature = try key.signature(for: result.signatureDigest.bytes)
		} catch {
			throw .invalidSignature
		}
		return result
	}

	/// Drops the oldest rotations of a chain that is too long to wrap again,
	/// keeping its original signature and signing the remaining ones anew.
	private func trimmed(
		with key: borrowing NetworkLockPrivateKey
	) throws(TailnetLockError) -> NodeKeySignature {
		guard kind == Kind.rotation else { return self }
		var keys = [publicKey]
		var current = nested
		while let signature = current {
			if let publicKey = signature.publicKey, !publicKey.isEmpty { keys.append(publicKey) }
			guard signature.kind == Kind.rotation else { break }
			current = signature.nested
		}
		guard keys.count > Self.maximumWrappedKeys else { return self }
		guard var result = current else { throw .malformedSignature("no original signature") }
		for publicKey in keys[..<(Self.maximumWrappedKeys - 1)].reversed() {
			result = try Self.rotation(to: publicKey, wrapping: result, with: key)
		}
		return result
	}
}
