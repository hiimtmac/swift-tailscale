// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterpart: tailscale.com v1.106.3 feature/c2n/c2n.go (`answerC2NPing`),
// which posts through the Noise client whatever host the URL names.
import Control
import NIOCore
import NIOHTTP1
import NIOHTTP2
import PlatformFoundation

extension ControlNativeSession {
	/// Posts the response on its own HTTP/2 stream of the Noise connection.
	/// The URL's host is only the `Host` header (control sends `unused`); the
	/// stream always reaches this session's control server. Go ignores the
	/// reply's status, so this only drains it, within Go's one-minute deadline.
	func postC2NResponse(
		_ response: [UInt8],
		to url: String
	) async throws(RegistrationError) {
		guard let target = C2NReplyTarget(url) else { throw .invalidURL }
		let body = ByteBuffer(bytes: response)
		try await ControlDeadline.run(
			clock: clock,
			deadline: clock.now.advanced(by: ControlLifecycle.c2nReplyTimeout),
			attempt: attempt,
			closesOnCancellation: false
		) { [connection, endpoint] in
			let socket = try await connection.multiplexer.openStream { channel in
				channel.eventLoop.makeCompletedFuture {
					try channel.pipeline.syncOperations.addHandler(
						HTTP2FramePayloadToHTTP1ClientCodec(httpProtocol: endpoint.usesTLS ? .https : .http)
					)
					return try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
						wrappingChannelSynchronously: channel
					)
				}
			}
			try await socket.executeThenClose { inbound, outbound in
				let head = HTTPRequestHead(
					version: .http2,
					method: .POST,
					uri: target.path,
					headers: HTTPHeaders([("Host", target.host), ("Content-Length", String(body.readableBytes))])
				)
				try await outbound.write(.head(head))
				try await outbound.write(.body(.byteBuffer(body)))
				try await outbound.write(.end(nil))
				for try await part in inbound {
					if case .end = part { return }
				}
			}
		}
	}
}

/// The request target and `Host` header for a c2n reply URL. Go's client
/// requires an absolute `http` or `https` URL.
struct C2NReplyTarget: Equatable {
	let host: String
	let path: String

	init?(_ url: String) {
		guard let components = URLComponents(string: url), let scheme = components.scheme?.lowercased(),
			scheme == "http" || scheme == "https", let host = components.percentEncodedHost, !host.isEmpty
		else { return nil }
		let name = host.contains(":") && !host.hasPrefix("[") ? "[\(host)]" : host
		self.host = components.port.map { "\(name):\($0)" } ?? name
		var path = components.percentEncodedPath
		if path.isEmpty { path = "/" }
		if let query = components.percentEncodedQuery { path += "?" + query }
		self.path = path
	}
}
