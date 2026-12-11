// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Orders a dial after its listener: a SYN that reaches a port before the
/// listener is bound is answered with a reset, so a test signals from inside
/// `withTCPListener` and adds its dialing tasks after `wait()` returns. One
/// task waits, as an `AsyncStream` allows a single consumer.
struct ListenerReadiness: Sendable {
	private let stream: AsyncStream<Void>
	private let continuation: AsyncStream<Void>.Continuation

	init() {
		(stream, continuation) = AsyncStream<Void>.makeStream()
	}

	/// Call once the listener is bound; a wait before or after this returns.
	func signal() {
		continuation.finish()
	}

	func wait() async {
		for await _ in stream {}
	}
}
