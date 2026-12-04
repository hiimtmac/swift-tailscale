// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack

/// A copyable receive capability valid only while its owning stream scope is
/// open. Use one receiving task per stream; TCP has one ordered byte sequence.
/// Keeping this capability after scope exit does not keep the socket open.
public struct TCPStreamReceiver: Sendable {
	let raw: Netstack::TCPStreamReceiver
	let lifetime: SocketLifetime

	/// Returns buffered bytes before orderly EOF (nil); reset and cancellation
	/// throw. Calls after the stream's owning scope closes fail; cancellation or
	/// node shutdown can take precedence over the stale-handle error.
	public func receive(maximumLength: Int? = nil) async throws(NodeError) -> [UInt8]? {
		do {
			return try await raw.receiveBytes(maximumLength: maximumLength)
		} catch {
			throw lifetime.error(error)
		}
	}
}
