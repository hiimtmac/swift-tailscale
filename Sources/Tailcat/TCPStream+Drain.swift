// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Tailscale

extension TCPStream {
	/// Queues the end-of-stream FIN and waits for the peer's TCP stack to
	/// acknowledge it and all preceding bytes. The receive half stays open.
	/// Throws `NodeError.timedOut` if the wait exceeds `timeout`.
	public borrowing func finishSendingAndDrain(timeout: Duration) async throws(NodeError) {
		try await sender.finishSendingAndDrain(timeout: timeout)
	}
}
