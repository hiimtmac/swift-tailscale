// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Keys
import NIOCore
import NIOHTTP1
import NIOHTTP2

enum ControlMapHTTP2 {
	private static func open(
		multiplexer: ControlHTTP2.Multiplexer,
		endpoint: ControlEndpoint
	) async throws(RegistrationError) -> NIOAsyncChannel<
		HTTPClientResponsePart, HTTPClientRequestPart
	> {
		do {
			return try await multiplexer.openStream { channel in
				channel.eventLoop.makeCompletedFuture {
					try channel.pipeline.syncOperations.addHandler(
						HTTP2FramePayloadToHTTP1ClientCodec(httpProtocol: endpoint.usesTLS ? .https : .http)
					)
					return try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
						wrappingChannelSynchronously: channel
					)
				}
			}
		} catch {
			throw .wrapping(error)
		}
	}

	private static func send(
		_ request: MapRequest,
		endpoint: ControlEndpoint,
		outbound: NIOAsyncChannelOutboundWriter<HTTPClientRequestPart>
	) async throws(RegistrationError) {
		do {
			let body = try ByteBuffer(bytes: ControlJSON.encode(request))
			let head = HTTPRequestHead(
				version: .http2,
				method: .POST,
				uri: endpoint.mapPath,
				headers: HTTPHeaders([
					("Host", endpoint.authority), ("Ts-Lb", request.nodeKey.description),
					("Content-Type", "application/json"), ("Content-Length", String(body.readableBytes)),
				])
			)
			try await outbound.write(.head(head))
			try await outbound.write(.body(.byteBuffer(body)))
			try await outbound.write(.end(nil))
		} catch {
			throw .wrapping(error)
		}
	}

	static func poll(
		multiplexer: ControlHTTP2.Multiplexer,
		endpoint: ControlEndpoint,
		request: MapRequest,
		onUpdate: @Sendable (MapResponse, NetmapSnapshot) async -> Bool
	) async throws(MapPollingError) {
		do {
			let socket = try await open(multiplexer: multiplexer, endpoint: endpoint)
			try await socket.executeThenClose { inbound, outbound in
				try await send(request, endpoint: endpoint, outbound: outbound)
				try await ControlMapStream.read(inbound, onUpdate: onUpdate)
			}
		} catch {
			throw .wrapping(error)
		}
	}

	static func update(
		multiplexer: ControlHTTP2.Multiplexer,
		endpoint: ControlEndpoint,
		request: MapRequest
	) async throws(RegistrationError) {
		do {
			let socket = try await open(multiplexer: multiplexer, endpoint: endpoint)
			try await socket.executeThenClose { inbound, outbound in
				try await send(request, endpoint: endpoint, outbound: outbound)
				_ = try await ControlHTTPResponse.collect(inbound, maximumBytes: 1024 * 1024)
			}
		} catch {
			throw .wrapping(error)
		}
	}
}
