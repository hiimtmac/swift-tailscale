// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore

extension StreamChannel {
	/// Join preceding delivery/completion callbacks before releasing the TCP
	/// owner. Always enqueue, even from this event loop: running inline would
	/// overtake callbacks already queued by a pump. Cancellation still joins.
	func joinEventLoopCallbacks() async {
		await withCheckedContinuation { continuation in
			eventLoop.execute { continuation.resume() }
		}
	}
}
