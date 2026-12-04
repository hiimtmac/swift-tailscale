// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
import Keys

/// Database-local hashing of all 32 public bytes in two UInt128 groups.
/// Keep the purpose-specific key and its existing equality; no wire encoding or
/// shared Keys API changes. Measured against the earlier byte-wise key hash.
struct PeerIndexKey<Purpose: KeyPurpose>: Hashable, Sendable {
	let key: PublicKey<Purpose>

	init(_ key: PublicKey<Purpose>) {
		self.key = key
	}

	static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		let left = lhs.key.bytes.bytes
		let right = rhs.key.bytes.bytes
		return left.load(fromByteOffset: 0, as: UInt128.self)
			== right.load(fromByteOffset: 0, as: UInt128.self)
			&& left.load(fromByteOffset: 16, as: UInt128.self)
				== right.load(fromByteOffset: 16, as: UInt128.self)
	}

	func hash(into hasher: inout Hasher) {
		let bytes = key.bytes.bytes
		hasher.combine(bytes.load(fromByteOffset: 0, as: UInt128.self))
		hasher.combine(bytes.load(fromByteOffset: 16, as: UInt128.self))
	}
}
