// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Immutable cached public half plus a purpose-specific native private key.
package struct KeyPair<Key: PairedPrivateKey & ~Copyable>: ~Copyable, Sendable,
	ExportableKey, Equatable
{
	package typealias RawBytes = Key.RawBytes
	package static var textPrefix: String { Key.textPrefix }
	private let storage: Key
	package let publicKey: PublicKey<Key.Purpose>

	package var privateKey: Key { borrow { storage } }

	package init(privateKey: consuming Key) {
		publicKey = privateKey.publicKey
		storage = privateKey
	}

	package init() {
		self.init(privateKey: Key())
	}

	package init(bytes: RawBytes) throws(KeyImportError) {
		try self.init(privateKey: Key(bytes: bytes))
	}

	package init(text: String) throws(KeyParseError) {
		try self.init(privateKey: Key(text: text))
	}

	private init(
		privateKey: consuming Key,
		publicKey: PublicKey<Key.Purpose>
	) {
		storage = privateKey
		self.publicKey = publicKey
	}

	package func clone() -> Self {
		Self(privateKey: storage.clone(), publicKey: publicKey)
	}

	package func copyBytes() -> RawBytes {
		storage.copyBytes()
	}

	package func withBytes<Result: ~Copyable, E: Error>(
		_ body: (Span<UInt8>) throws(E) -> Result
	) throws(E) -> Result {
		try storage.withBytes(body)
	}

	package var debugDescription: String {
		"KeyPair(public: \(publicKey.description), private: [redacted])"
	}
	package var description: String { debugDescription }

	package static func == (
		lhs: borrowing Self,
		rhs: borrowing Self
	) -> Bool {
		guard lhs.publicKey == rhs.publicKey else { return false }
		return lhs.storage == rhs.storage
	}
}

package typealias NodeKeyPair = KeyPair<NodePrivateKey>
package typealias MachineKeyPair = KeyPair<MachinePrivateKey>
package typealias DiscoKeyPair = KeyPair<DiscoPrivateKey>
package typealias NetworkLockKeyPair = KeyPair<NetworkLockPrivateKey>
