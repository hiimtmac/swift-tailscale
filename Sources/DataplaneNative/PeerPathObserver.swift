// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Dataplane

/// Resets are idempotent: retain their union while a consumer is suspended,
/// with each address's latest path (true when direct). The one-element stream
/// only wakes the owner; addresses never live in its dropping buffer. Actor
/// isolation protects both registration and draining.
struct PeerPathObserver {
	var pending: [IPAddress: Bool] = [:]
	let wake: AsyncStream<Void>.Continuation
}
