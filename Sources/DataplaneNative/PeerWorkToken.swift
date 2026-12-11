// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
package import Transport

/// A result can affect routing only while this runtime and peer generation exist.
package struct PeerWorkToken: Sendable {
	package let peer: PeerID
	let generation: UInt64
	// A bare ObjectIdentifier may be reused after its actor dies. A weak actor
	// reference rejects expired owners without extending the runtime/key lifetime.
	weak var owner: any Actor?
}
