// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys

// package: Swift Build's Darwin prelink localizes internal type descriptors that
// release cross-module optimization references; `package` keeps them linkable.
/// Owned alongside peers by a single endpoint. IDs never need a shared lock.
package struct EndpointState: ~Copyable, Sendable {
	let key: NodePrivateKey
	var sessions: [SessionID: PeerID] = [:]
	var timestamps = TAI64NClock()

	init(key: consuming NodePrivateKey) {
		self.key = key
	}

	func allocateID() -> SessionID {
		// Zero denotes the initiation bucket in the reference receive dispatcher.
		// Reserve it rather than issuing a session that cannot receive packets.
		var id = SessionID.random()
		while id.rawValue == 0 || sessions[id] != nil { id = .random() }
		return id
	}
}
