// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Keys
import Synchronization

/// The control server's Noise key from `/key`, kept
/// across reconnects as Go's `Direct.serverNoiseKey` is. Rust fetched it before
/// every attempt: one more TCP and TLS connection, and a DNS lookup of the
/// control host even when a dial-plan address would otherwise have connected.
/// A protocol rejection drops it, so a rotated key is fetched again.
final class ControlKeyCache: Sendable {
	private let key = Mutex<MachinePublicKey?>(nil)

	var value: MachinePublicKey? { key.withLock { $0 } }

	func store(_ value: MachinePublicKey) { key.withLock { $0 = value } }

	/// Drops the key after a failure a stale key could explain: Noise or an HTTP
	/// rejection of the upgrade. Transport failures and timeouts keep it.
	func invalidate(after error: RegistrationError) {
		switch error {
		case .noise, .httpStatus, .invalidResponse: key.withLock { $0 = nil }
		default: break
		}
	}
}
