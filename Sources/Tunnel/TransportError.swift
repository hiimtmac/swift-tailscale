// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import CryptoPrimitives

package enum TransportError: Error, Equatable {
	case invalidMessage
	case wrongReceiver
	/// Duplicate, too old, or at/above the Go receive counter limit.
	case replayedCounter
	case noActiveSession
	case noPendingSession
	case cipher(AEADError)
}
