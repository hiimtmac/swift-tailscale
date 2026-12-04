// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import CryptoPrimitives
import PlatformFoundation

/// Immutable native backing for persistent transcript/chaining bytes. Linux
/// Crypto clears its final owner's full allocation; see check-noise-state.sh.
/// Inline KDF/hash temporaries and caller buffers are outside that guarantee.
struct StateBytes: ~Copyable, Sendable {
	private let storage: SymmetricKey

	init(_ bytes: InlineArray<32, UInt8>) {
		storage = SymmetricKey(inlineBytes: bytes)
	}

	private init(storage: SymmetricKey) {
		self.storage = storage
	}

	func clone() -> Self {
		Self(storage: storage)
	}

	func withBytes<Result: ~Copyable, E: Error>(
		_ body: (Span<UInt8>) throws(E) -> Result
	) throws(E) -> Result {
		// Foundation's safe bridge requires a Copyable result; move the actual
		// result through a local optional while returning Void through the bridge.
		var result: Result?
		try storage.withBytes { (raw: RawSpan) throws(E) in
			result = try body(Span(viewing: raw))
		}
		return result.take()!
	}
}
