// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package import NIOCore
package import NIOHTTP1
package import NIOSSL
import PlatformFoundation

/// Bounded ACME HTTPS requests reuse the verified native control socket boundary.
/// Each request owns its connection; no redirects or proxy credential forwarding.
package enum CertificateHTTP {
	package struct Response: Sendable {
		package let status: Int
		package let headers: HTTPHeaders
		package let body: ByteBuffer

		package init(
			status: Int,
			headers: HTTPHeaders,
			body: ByteBuffer
		) {
			self.status = status
			self.headers = headers
			self.body = body
		}
	}

	package static func request<C: Clock<Duration>>(
		url: String,
		method: HTTPMethod,
		body: ByteBuffer?,
		clock: C,
		timeout: Duration = .seconds(30),
		trustRoots: NIOSSLTrustRoots = .default,
		proxies: ProxyConfiguration? = nil
	) async throws(RegistrationError) -> Response {
		let endpoint = try ControlEndpoint(url)
		guard endpoint.usesTLS, endpoint.url.user() == nil, endpoint.url.password() == nil,
			endpoint.url.fragment() == nil
		else { throw .invalidURL }
		let attempt = ControlConnectionAttempt()
		defer { attempt.cancel() }
		return try await ControlDeadline.run(
			clock: clock,
			deadline: clock.now.advanced(by: timeout),
			attempt: attempt
		) {
			let socket = try await ControlSocket.connect(
				endpoint: endpoint,
				address: nil,
				trustRoots: trustRoots,
				proxies: proxies,
				attempt: attempt,
				clock: clock
			) { channel, _ in
				try channel.pipeline.syncOperations.addHTTPClientHandlers()
				return try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
					wrappingChannelSynchronously: channel
				)
			}
			return try await socket.executeThenClose { inbound, outbound in
				var path = endpoint.url.path(percentEncoded: true)
				if path.isEmpty { path = "/" }
				if let query = endpoint.url.query(percentEncoded: true) { path += "?" + query }
				var headers = HTTPHeaders([("Host", endpoint.authority), ("Connection", "close")])
				if let body {
					headers.add(name: "Content-Type", value: "application/jose+json")
					headers.add(name: "Content-Length", value: String(body.readableBytes))
				}
				try await outbound.write(.head(.init(version: .http1_1, method: method, uri: path, headers: headers)))
				if let body { try await outbound.write(.body(.byteBuffer(body))) }
				try await outbound.write(.end(nil))
				var head: HTTPResponseHead?
				var bytes = ByteBuffer()
				for try await part in inbound {
					try Task.checkCancellation()
					switch part {
					case .head(let value):
						guard head == nil, value.status.code >= 200 else { throw RegistrationError.invalidResponse }
						head = value
					case .body(let chunk):
						guard head != nil else { throw RegistrationError.invalidResponse }
						guard chunk.readableBytes <= 1024 * 1024 - bytes.readableBytes else {
							throw RegistrationError.responseTooLarge
						}
						bytes.writeImmutableBuffer(chunk)
					case .end:
						guard let head else { throw RegistrationError.invalidResponse }
						return Response(status: Int(head.status.code), headers: head.headers, body: bytes)
					}
				}
				throw RegistrationError.invalidResponse
			}
		}
	}
}
