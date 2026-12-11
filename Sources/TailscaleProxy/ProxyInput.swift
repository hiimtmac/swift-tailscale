// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore

/// The handshake and upload share one iterator. Actor ownership prevents an
/// iterator from being copied across tasks; there is exactly one reader at a time.
@_spi(AdapterSupport) public actor ProxyInput {
	private var iterator: NIOAsyncChannelInboundStream<ProxyMessage>.AsyncIterator?

	public init(_ input: NIOAsyncChannelInboundStream<ProxyMessage>) {
		iterator = input.makeAsyncIterator()
	}

	public func next() async throws(ProxyConnectionError) -> ProxyMessage? {
		guard var current = iterator else { throw .concurrentRead }
		iterator = nil
		defer { iterator = current }
		do {
			return try await current.next(isolation: #isolation)
		} catch {
			throw .transport(error)
		}
	}
}
