// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import DNS
import NIOCore
import NIOEmbedded
import NIOHTTP1
package import NIOSSL

/// RFC 7766 DNS over TCP: one length-prefixed query and its reply.
package enum DNSOverTCP {
	package static func exchange<S: DNSByteStream>(
		_ query: DNSQuery,
		over stream: S
	) async throws(DNSExchangeError<S.Failure>) -> DNSResponse {
		let message = query.bytes
		do {
			// RFC 7766 §8: a two-byte big-endian length prefix.
			try await stream.write([UInt8(message.count >> 8), UInt8(message.count & 0xFF)] + message)
		} catch {
			throw .stream(error)
		}
		var buffer: [UInt8] = []
		while true {
			if buffer.count >= 2 {
				let length = Int(buffer[0]) << 8 | Int(buffer[1])
				if buffer.count >= length + 2 {
					do {
						return try DNSResponse(Array(buffer[2..<(length + 2)]), answering: query)
					} catch {
						throw .resolver
					}
				}
			}
			let bytes: [UInt8]?
			do {
				bytes = try await stream.read()
			} catch {
				throw .stream(error)
			}
			guard let bytes else { throw .resolver }
			buffer += bytes
		}
	}
}

/// RFC 8484 DNS over HTTPS with POST, one query per connection, as Go's
/// `dohConn` sends it: HTTP/1.1, and TLS for `https://`, with NIO's handlers in
/// a ``ConfinedPipeline`` whose bytes travel over the stream.
package enum DoHExchange {
	/// A reply larger than any DNS message is refused.
	package static let maximumReply = 65_535

	/// The reply body for `message`, posted to `target` over `stream`.
	package static func run<S: DNSByteStream>(
		_ message: [UInt8],
		target: DoHTarget,
		tls: NIOSSLContext?,
		over stream: S
	) async throws(DNSExchangeError<S.Failure>) -> [UInt8] {
		let pipeline: ConfinedPipeline
		do {
			let serverName = target.literal == nil ? target.host : nil
			// An IP-literal resolver has no SNI name; NIOSSL then matches the
			// certificate against the channel's remote address, so it must be
			// the resolver's, not the embedded channel's placeholder.
			let remote = try target.literal.map { _ in try SocketAddress(ipAddress: target.host, port: Int(target.port))
			}
			pipeline = try await ConfinedPipeline.make(remoteAddress: remote) { channel in
				let handlers = channel.pipeline.syncOperations
				if let tls {
					try handlers.addHandler(NIOSSLClientHandler(context: tls, serverHostname: serverName))
				}
				try handlers.addHandler(HTTPRequestEncoder())
				try handlers.addHandler(ByteToMessageHandler(HTTPResponseDecoder(leftOverBytesStrategy: .dropBytes)))
			}
		} catch {
			throw .resolver
		}
		do {
			let body = try await exchange(message, target: target, pipeline: pipeline, over: stream)
			await pipeline.close()
			return body
		} catch {
			await pipeline.close()
			throw error
		}
	}

	private static func exchange<S: DNSByteStream>(
		_ message: [UInt8],
		target: DoHTarget,
		pipeline: ConfinedPipeline,
		over stream: S
	) async throws(DNSExchangeError<S.Failure>) -> [UInt8] {
		var head = HTTPRequestHead(version: .http1_1, method: .POST, uri: target.path)
		head.headers.add(name: "Host", value: target.hostHeader)
		head.headers.add(name: "Content-Type", value: "application/dns-message")
		head.headers.add(name: "Accept", value: "application/dns-message")
		head.headers.add(name: "Content-Length", value: String(message.count))
		head.headers.add(name: "Connection", value: "close")
		do {
			try await pipeline.write(HTTPClientRequestPart.head(head))
			try await pipeline.write(HTTPClientRequestPart.body(.byteBuffer(ByteBuffer(bytes: message))))
			try await pipeline.write(HTTPClientRequestPart.end(nil))
		} catch {
			throw .resolver
		}
		var response = Response()
		var inbound: [UInt8]?
		var closed = false
		while true {
			let output: (outbound: [UInt8], parts: [HTTPClientResponsePart])
			do {
				output = try await pipeline.step(inbound: inbound, closed: closed, as: HTTPClientResponsePart.self)
			} catch {
				throw .resolver
			}
			if !output.outbound.isEmpty {
				do {
					try await stream.write(output.outbound)
				} catch {
					throw .stream(error)
				}
			}
			guard let parts = response.consume(output.parts) else { throw .resolver }
			if let body = parts { return body }
			// A response without a length ends at the server's close.
			guard !closed else { throw .resolver }
			do {
				inbound = try await stream.read()
			} catch {
				throw .stream(error)
			}
			closed = inbound == nil
		}
	}

	/// The decoded response so far.
	private struct Response {
		var status: HTTPResponseStatus?
		var contentType: String?
		var body: [UInt8] = []

		/// `.some(body)` once the response ended meeting Go's `dohConn`
		/// requirements (status 200 and the DNS message content type),
		/// `.some(nil)` while incomplete, and nil when refused.
		mutating func consume(_ parts: [HTTPClientResponsePart]) -> [UInt8]?? {
			for part in parts {
				switch part {
				case .head(let head):
					// Skip 1xx interim responses.
					guard head.status.code >= 200 else { continue }
					status = head.status
					contentType = head.headers.first(name: "Content-Type")
				case .body(let buffer):
					body += Array(buffer: buffer)
					guard body.count <= DoHExchange.maximumReply else { return nil }
				case .end:
					guard status == .ok, contentType == "application/dns-message" else { return nil }
					return .some(body)
				}
			}
			return .some(nil)
		}
	}
}
