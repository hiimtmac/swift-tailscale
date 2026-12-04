// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Owned timestamp fields; values are preserved without interpreting their clock.
@usableFromInline
package struct ICMPv4Timestamp: Equatable, Sendable {
	package let id: UInt16
	package let sequence: UInt16
	package let originate: UInt32
	package let receive: UInt32
	package let transmit: UInt32

	package init(
		id: UInt16,
		sequence: UInt16,
		originate: UInt32,
		receive: UInt32,
		transmit: UInt32
	) {
		self.id = id
		self.sequence = sequence
		self.originate = originate
		self.receive = receive
		self.transmit = transmit
	}
}
