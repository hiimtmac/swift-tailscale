// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack

/// Allows a task group to accept and handle concurrent connections. It cannot
/// reopen a listener after that listener's owning scope has finished.
public struct TCPAcceptor: Sendable {
	let raw: Netstack::TCPAcceptor
	let lifetime: SocketLifetime

	public func withConnection<R: Sendable, E: Error>(
		body: @Sendable (borrowing TCPStream) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let stream: TCPStream
		do {
			stream = try await TCPStream(raw.accept(), lifetime: lifetime)
		} catch {
			throw .operation(lifetime.error(error))
		}
		return try await stream.withScope(body: body)
	}
}
