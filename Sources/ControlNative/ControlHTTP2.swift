// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import NIOCore
import NIOHTTP1
import NIOHTTP2
import Noise
import Synchronization

enum ControlHTTP2 {
	/// Per-stream receive window: Go's HTTP/2 client default.
	static var streamWindow: Int { 4 << 20 }

	typealias Multiplexer = NIOHTTP2Handler.AsyncStreamMultiplexer<Void>

	static func install(
		session: consuming Session,
		on connection: ControlHTTPUpgrade.Connection
	) async throws(RegistrationError) -> Multiplexer {
		do {
			// The caller and event loop share this one-shot handoff. The session cannot
			// be copied and is removed under the lock before constructing its owners.
			let pending = Mutex<Session?>(session)
			return try await connection.channel.eventLoop.submit {
				let channel = connection.channel
				let handler = pending.withLock { state in
					state.take()!.withDirectionalKeys { tx, rx, _ in
						ControlNoiseHandler(
							tx: ControlRecordCodec(cipher: tx),
							rx: ControlRecordCodec(cipher: rx)
						)
					}
				}
				try channel.pipeline.syncOperations.addHandler(handler)
				var configuration = NIOHTTP2Handler.Configuration()
				configuration.connection.initialSettings.append(
					HTTP2Setting(parameter: .enablePush, value: 0)
				)
				// NIO's 64 KiB windows let control send one
				// window per round trip of the uncompressed netmap. Go's HTTP/2 client
				// advertises 4 MiB per stream (x/net/http2 transport.go). A 700 KB
				// map at 50 ms RTT took 1.05 s with the defaults, 0.10 s with these.
				configuration.connection.initialSettings.append(
					HTTP2Setting(parameter: .initialWindowSize, value: Self.streamWindow)
				)
				configuration.stream.targetWindowSize = Self.streamWindow
				configuration.connection.targetWindowSize = 4 * Self.streamWindow
				let mux: Multiplexer = try channel.pipeline.syncOperations.configureAsyncHTTP2Pipeline(
					mode: .client,
					configuration: configuration
				) { stream in
					stream.close()
				}
				let gate = connection.gate.value
				let context = try channel.pipeline.syncOperations.context(handler: gate)
				try gate.replay(context: context)
				channel.pipeline.syncOperations.removeHandler(gate, promise: nil)
				channel.setOption(ChannelOptions.autoRead, value: true).whenFailure { error in
					channel.pipeline.fireErrorCaught(error)
					channel.close(promise: nil)
				}
				return mux
			}.get()

		} catch {
			throw .wrapping(error)
		}
	}

	static func post(
		multiplexer: Multiplexer,
		endpoint: ControlEndpoint,
		body: ByteBuffer,
		nodeKey: String
	) async throws(RegistrationError) -> RegisterResponse {
		do {
			let socket = try await multiplexer.openStream { channel in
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
					method: .POST,
					uri: endpoint.registrationPath,
					headers: HTTPHeaders([
						("Host", endpoint.authority), ("Ts-Lb", nodeKey),
						("Content-Type", "application/json"), ("Content-Length", String(body.readableBytes)),
					])
				)
				try await outbound.write(.head(head))
				try await outbound.write(.body(.byteBuffer(body)))
				try await outbound.write(.end(nil))
				let response = try await ControlHTTPResponse.collect(
					inbound,
					maximumBytes: 1024 * 1024
				)
				do {
					return try ControlJSON.decode(
						RegisterResponse.self,
						from: response.readableBytesUInt8Span,
						onFailure: { $0.log(response: "register") }
					)
				} catch {
					throw RegistrationError.invalidResponse
				}
			}

		} catch {
			throw .wrapping(error)
		}
	}
}
