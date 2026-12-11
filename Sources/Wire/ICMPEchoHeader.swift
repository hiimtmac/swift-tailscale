// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Owned echo identity: a sender-selected identifier and sequence number.
@usableFromInline
package struct ICMPEchoHeader: Equatable, Sendable {
	@usableFromInline
	package let id: UInt16
	@usableFromInline
	package let sequence: UInt16

	@inlinable
	package init(
		id: UInt16,
		sequence: UInt16
	) {
		self.id = id
		self.sequence = sequence
	}
}
