// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension IPPrefix {
	/// Reconstruct the prefix represented by a node path and a local bitmap index.
	@usableFromInline
	package static func prefixFromPath(
		_ path: Span<UInt8>,
		depth: Int,
		ipv4: Bool,
		index: BaseIndex
	) -> IPPrefix {
		let depth = depth & 15
		let (octet, length) = index.prefix
		return IPPrefix.pathPrefix(path, depth: depth, ipv4: ipv4, octet: octet, bits: depth * 8 + Int(length))
	}

	@usableFromInline
	package static func fringePrefix(
		_ path: Span<UInt8>,
		depth: Int,
		ipv4: Bool,
		octet: UInt8
	) -> IPPrefix {
		let depth = depth & 15
		return IPPrefix.pathPrefix(path, depth: depth, ipv4: ipv4, octet: octet, bits: (depth + 1) * 8)
	}

	private static func pathPrefix(
		_ path: Span<UInt8>,
		depth: Int,
		ipv4: Bool,
		octet: UInt8,
		bits: Int
	) -> IPPrefix {
		func byte(_ i: Int) -> UInt8 {
			if i == depth { return octet }
			return i < depth && i < path.count ? path[i] : 0
		}

		let address: IPAddress =
			ipv4
			? .v4(InlineArray<4, UInt8> { byte($0) })
			: .v6(InlineArray<16, UInt8> { byte($0) })
		return IPPrefix(address, length: UInt8(bits))
	}
}
