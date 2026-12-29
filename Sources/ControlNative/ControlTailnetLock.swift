// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go v1.106.3 `ipn/ipnlocal/tailnet-lock.go`: tkaFetchBootstrap, tkaDoSyncOffer and
// tkaDoSyncSend.
import Control
import Keys
import NIOCore
import NIOHTTP1
import NIOHTTP2

extension ControlNativeSession {
	/// Go's limit is 512 MiB. A long real chain, 2,000 updates, is under 1 MiB.
	private static var maximumLockResponse: Int { 64 << 20 }

	/// Go sends these as GET with a JSON body, each on its own HTTP/2 stream, within
	/// one minute.
	func requestTailnetLock(
		path: String,
		body: [UInt8]
	) async throws(RegistrationError) -> [UInt8] {
		let body = ByteBuffer(bytes: body)
		do {
			let response = try await ControlDeadline.run(
				clock: clock,
				deadline: clock.now.advanced(by: .seconds(60)),
				attempt: attempt,
				closesOnCancellation: false
			) { [connection, endpoint, registration] in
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
				return try await socket.executeThenClose { inbound, outbound in
					let head = HTTPRequestHead(
						version: .http2,
						method: .GET,
						uri: path,
						headers: HTTPHeaders([
							("Host", endpoint.authority), ("Ts-Lb", registration.nodeKey.description),
							("Content-Type", "application/json"), ("Content-Length", String(body.readableBytes)),
						])
					)
					try await outbound.write(.head(head))
					try await outbound.write(.body(.byteBuffer(body)))
					try await outbound.write(.end(nil))
					return try await ControlHTTPResponse.collect(
						inbound,
						maximumBytes: Self.maximumLockResponse,
						requiredStatus: 200
					)
				}
			}
			return Array(response.readableBytesView)
		} catch {
			throw .wrapping(error)
		}
	}
}
