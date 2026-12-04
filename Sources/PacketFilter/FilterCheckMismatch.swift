// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Diagnostic emitted by CheckingFilter; decisions still come from its primary.
package struct FilterCheckMismatch: Sendable {
	package enum Outcome: Sendable {
		case names(primary: String?, checked: String?)
		case decisions(primary: Bool, checked: Bool)
	}
	package let packet: PacketInfo
	package let caps: [String]
	package let outcome: Outcome
}
