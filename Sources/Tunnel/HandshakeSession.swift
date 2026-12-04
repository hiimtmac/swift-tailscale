// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Noise

/// Unique directional keys and routing IDs, consumed into a ``BidiSession``.
/// No counters, replay window, timers or packet I/O live in this result.
package struct HandshakeSession: ~Copyable, Sendable {
	package let keys: Noise::Session
	package let localID: SessionID
	package let peerID: SessionID

	init(
		keys: consuming Noise::Session,
		localID: SessionID,
		peerID: SessionID
	) {
		self.keys = keys
		self.localID = localID
		self.peerID = peerID
	}
}
