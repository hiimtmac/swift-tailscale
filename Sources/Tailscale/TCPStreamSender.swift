// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack

/// A copyable send capability that is valid while its owning stream scope is open.
/// Keeping a sender after scope exit does not keep the socket open: subsequent
/// nonempty writes and finishSending fail. Empty send/writeAll calls remain no-ops.
public struct TCPStreamSender: Sendable {
	let raw: Netstack::TCPStreamSender
	let lifetime: SocketLifetime

	public func send(_ bytes: [UInt8]) async throws(NodeError) -> Int {
		// Empty byte-stream writes are a no-op, matching writeAll. Rust's raw
		// command waits on zero progress; exposing that here would suspend forever.
		guard !bytes.isEmpty else { return 0 }
		do {
			return try await raw.send(bytes)
		} catch {
			throw lifetime.error(error)
		}
	}

	public func writeAll(_ bytes: [UInt8]) async throws(NodeError) {
		var offset = 0
		do {
			while offset < bytes.count {
				offset += try await raw.send(bytes, from: offset)
			}
		} catch {
			throw lifetime.error(error)
		}
	}

	public func finishSending() async throws(NodeError) {
		do {
			try await raw.finishSending()
		} catch {
			throw lifetime.error(error)
		}
	}

	package func finishSendingAndDrain(timeout: Duration) async throws(NodeError) {
		do {
			try await raw.finishSendingAndDrain(timeout: timeout)
		} catch {
			throw lifetime.error(error)
		}
	}
}
