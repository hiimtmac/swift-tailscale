// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP
import DERPNative
import NIOCore
import NIOEmbedded

extension ParserFuzz {
	/// Exercises NIO's HTTP parser and our switch to raw DERP bytes together.
	/// EmbeddedChannel confines every handler to this synchronous test event loop;
	/// close/finish terminates both async stream halves without creating Swift tasks.
	package static func derpHTTP(_ input: Span<UInt8>) {
		let channel = EmbeddedChannel()
		do {
			let upgraded = try HTTPTransport.configureHTTP(on: channel, authority: "localhost")
			try channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 443)).wait()
			var bytes = ByteBuffer()
			bytes.writeBytes(input.bytes)
			let split = input.isEmpty ? 0 : min(Int(input[0]), input.count)
			if let prefix = bytes.readSlice(length: split) { _ = try? channel.writeInbound(prefix) }
			if channel.isActive { _ = try? channel.writeInbound(bytes) }
			// Rejections already close the channel. Still drain its event loop so NIO
			// removes handlers and releases the delayed close work before this sample ends.
			_ = try? channel.finish(acceptAlreadyClosed: true)
			try channel.closeFuture.wait()
			// Every input must resolve the upgrade promise, even EOF during headers.
			// A successful upgrade is closed here too; no socket escapes fuzz execution.
			if let socket = try? upgraded.wait() { precondition(!socket.channel.isActive) }
			precondition(!channel.isActive)
		} catch {
			preconditionFailure("HTTP fuzz transport setup failed: \(error)")
		}
	}
}
