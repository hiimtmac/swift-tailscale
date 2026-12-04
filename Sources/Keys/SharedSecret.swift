// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import PlatformFoundation

/// Native X25519 output. Derive a cipher key with a KDF before encrypting.
/// Final-owner cleanup is provided by Crypto's SecureBytes on Linux.
package struct SharedSecret: ~Copyable, Sendable, ZeroizeOnDrop {
	private enum Storage: Sendable {
		case native(Crypto::SharedSecret)
		/// X25519's defined all-zero output for a low-order peer. It holds no
		/// secret bytes. Apple CryptoKit refuses to return it.
		case lowOrder
	}

	private let storage: Storage

	init(_ storage: Crypto::SharedSecret) {
		self.storage = .native(storage)
	}

	private init(storage: Storage) {
		self.storage = storage
	}

	/// The result Go's box.Precompute and Rust's SalsaBox use for a low-order peer.
	static var lowOrder: Self { Self(storage: .lowOrder) }

	package func withBytes<Result: ~Copyable, E: Error>(
		_ body: (Span<UInt8>) throws(E) -> Result
	) throws(E) -> Result {
		switch storage {
		case .native(let native):
			// Foundation's safe bridge currently requires a Copyable return value.
			// Return Void through that bridge and move the owned result out afterward.
			var result: Result?
			try native.withBytes { (raw: RawSpan) throws(E) in
				result = try body(Span(viewing: raw))
			}
			return result.take()!
		case .lowOrder:
			let zeros = InlineArray<32, UInt8>(repeating: 0)
			return try body(zeros.span)
		}
	}

	package var description: String { "SharedSecret([redacted])" }
	package var debugDescription: String { description }
}
