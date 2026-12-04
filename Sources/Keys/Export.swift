// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An explicit export snapshot that permits text serialization.
/// This wrapper retains the native secret's backing without exposing a mutable
/// alias. Final-owner cleanup belongs to swift-crypto; copied output belongs to the caller.
package struct Export<Key: ExportableKey & ~Copyable>: ~Copyable, Sendable {
	private let key: Key

	init(_ key: consuming Key) {
		self.key = key
	}

	package init(text: String) throws(KeyParseError) {
		key = try Key(text: text)
	}

	/// Explicitly creates caller-owned secret text; String storage is not securely
	/// erased. Not named `description`, so ordinary string conversion and logging
	/// conventions never reach the private key.
	package var text: String {
		key.withBytes { KeyText.format($0, prefix: Key.textPrefix) }
	}

	package init(bytes: Key.RawBytes) throws(KeyImportError) {
		key = try Key(bytes: bytes)
	}

	/// Return independent, caller-owned bytes. The caller is responsible for this copy.
	package func copyBytes() -> Key.RawBytes {
		key.copyBytes()
	}

	/// Preserve the export snapshot, matching Rust's cloning import operation.
	package func importKey() -> Key {
		key.clone()
	}

	package func clone() -> Self {
		Self(key.clone())
	}

	package func withBytes<Result: ~Copyable, E: Error>(
		_ body: (Span<UInt8>) throws(E) -> Result
	) throws(E) -> Result {
		try key.withBytes(body)
	}

	package var debugDescription: String { key.debugDescription }
}
