// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore

@MainActor
extension BrowserByteChannel {
	/// Drive protocol-produced bytes through actual browser backpressure. The
	/// promise succeeds when send() accepts the owned bytes, not on peer receipt.
	func flushToBrowserSocket(_ socket: Int) async throws(BrowserHostFailure) {
		do {
			guard loop.run() else { throw BrowserChannelError.bufferLimit }
			for _ in 0..<10_000 {
				guard let write = takeOutbound() else {
					try checkError()
					return
				}
				try await BrowserCoreHost.transport.write(socket, bytes: Array(write.bytes.readableBytesView))
				completeOutbound(write)
				guard loop.run() else { throw BrowserChannelError.bufferLimit }
			}
			throw BrowserChannelError.bufferLimit
		} catch {
			errorCaught0(error: error)
			loop.run()
			throw BrowserHostFailure(message: "Browser channel write failed: \(error)")
		}
	}

	func readFromBrowserSocket(
		_ socket: Int,
		maximum: Int,
		idle: Bool = false
	) async throws(BrowserHostFailure) -> Int {
		do {
			let bytes =
				try await BrowserCoreHost.transport.read(socket, maximum: maximum, idle: idle)
			guard bytes.count > 0 else { return 0 }
			try receive(ByteBuffer(bytes: bytes))
			guard loop.run() else { throw BrowserChannelError.bufferLimit }
			return bytes.count
		} catch {
			errorCaught0(error: error)
			loop.run()
			throw BrowserHostFailure(message: "Browser channel read failed: \(error)")
		}
	}
}
