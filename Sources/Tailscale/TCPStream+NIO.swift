// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack
package import NIOCore

extension TCPStreamReceiver {
	/// Package-only transport support; the ordinary public API retains arrays.
	package func receiveByteBuffer(maximumLength: Int) async throws(NodeError) -> ByteBuffer? {
		do {
			return try await raw.receive(as: SocketByteBuffer.self, maximumLength: maximumLength)?.buffer
		} catch {
			throw lifetime.error(error)
		}
	}

	/// Returns once the peer has finished sending or reset the connection, like a
	/// socket's read-EOF event; buffered bytes remain for `receiveByteBuffer`.
	package func waitForPeerClose() async throws(NodeError) {
		do {
			try await raw.waitForReceiveClosed()
		} catch {
			throw lifetime.error(error)
		}
	}
}

extension TCPStreamSender {
	package func writeAll(_ buffer: ByteBuffer) async throws(NodeError) {
		var offset = 0
		let owned = SocketByteBuffer(buffer)
		do {
			while offset < owned.count {
				offset += try await raw.send(buffer: owned, from: offset)
			}
		} catch {
			throw lifetime.error(error)
		}
	}
}

extension TCPStream {
	/// Whether small writes are sent at once (`true`) or held back by Nagle's
	/// algorithm until earlier data is acknowledged (`false`, the default, as
	/// in the reference). Nagle batches small writes into fewer segments; it
	/// can delay a write-write-read exchange by a round trip plus the peer's
	/// delayed ACK, so request/response protocols may prefer `true`, as Go's
	/// tsnet streams default to. Bulk senders keep the default: making it the
	/// node default cost 8.7% of relay send throughput.
	public borrowing func setNoDelay(_ enabled: Bool) async throws(NodeError) {
		do {
			try await raw.setNoDelay(enabled)
		} catch {
			throw lifetime.error(error)
		}
	}
}
