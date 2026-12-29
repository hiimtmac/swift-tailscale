// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Dataplane
import DERP
import NIOCore
import NIOHPACK
import NIOHTTP2
import Noise
import Synchronization
import Transport

@MainActor
struct BrowserControlConnection<C: Clock<Duration>>: ~Copyable {
	let socket: Int
	let loop: BrowserEventLoop<C>
	let channel: BrowserByteChannel<C>
	let response = BrowserEnrollmentResponse()

	init(
		socket: Int,
		noise: ControlNoiseHandler,
		clock: C
	) throws(BrowserHostFailure) {
		self.socket = socket
		loop = BrowserEventLoop(clock: clock)
		channel = BrowserByteChannel(loop: loop)
		var configuration = NIOHTTP2Handler.ConnectionConfiguration()
		configuration.initialSettings.append(HTTP2Setting(parameter: .enablePush, value: 0))
		do {
			try channel.pipeline.syncOperations.addHandlers(
				noise,
				NIOHTTP2Handler(mode: .client, connectionConfiguration: configuration),
				response
			)
			channel.activate()
		} catch {
			channel.stop()
			loop.shutdown()
			throw BrowserHostFailure(message: "Control pipeline setup failed")
		}
	}

	func stop() {
		channel.stop()
		loop.shutdown()
	}

	/// Sends a request whose response becomes the primary one, read by
	/// ``takeResponse()`` and ``collect()``.
	func request(
		authority: String,
		path: String,
		nodeKey: String,
		body: [UInt8]
	) async throws(BrowserHostFailure) {
		try requireBrowser(body.count <= 16_384, "Control request exceeds the size limit")
		try await send(response.beginPrimary(), authority: authority, path: path, nodeKey: nodeKey, body: body)
	}

	/// P6: sends a request on its own stream while the primary one, the map
	/// stream, stays open, and waits for its response. Primary bytes read
	/// meanwhile stay buffered for ``takeResponse()``. Only one at a time.
	func exchangeAuxiliary(
		authority: String,
		path: String,
		nodeKey: String,
		body: [UInt8],
		method: String = "POST"
	) async throws(BrowserHostFailure) -> (status: Int, body: ByteBuffer) {
		try requireBrowser(body.count <= 16_384, "Control request exceeds the size limit")
		try await send(
			response.beginAuxiliary(),
			authority: authority,
			path: path,
			nodeKey: nodeKey,
			body: body,
			method: method
		)
		var received = ByteBuffer()
		for _ in 0..<1024 {
			guard let result = response.takeAuxiliary(channel: channel) else {
				throw BrowserHostFailure(message: "Control auxiliary response missing")
			}
			try requireBrowser(!result.invalid, "Invalid or oversized control response")
			try requireBrowser(
				result.body.readableBytes <= 1_048_576 - received.readableBytes,
				"Control response limit"
			)
			received.writeImmutableBuffer(result.body)
			if result.ended {
				guard let status = result.status else {
					throw BrowserHostFailure(message: "Control response has no status")
				}
				return (status, received)
			}
			try await read()
		}
		throw BrowserHostFailure(message: "Control response exceeded the size limit")
	}

	private func send(
		_ id: HTTP2StreamID,
		authority: String,
		path: String,
		nodeKey: String,
		body: [UInt8],
		method: String = "POST"
	) async throws(BrowserHostFailure) {
		let sent: EventLoopFuture<Void> = channel.write(
			HTTP2Frame(
				streamID: id,
				payload: .headers(
					.init(
						headers: HPACKHeaders([
							(":method", method), (":scheme", "https"), (":authority", authority), (":path", path),
							("ts-lb", nodeKey), ("content-type", "application/json"),
							("content-length", String(body.count)),
						])
					)
				)
			)
		)
		let data: EventLoopFuture<Void> = channel.writeAndFlush(
			HTTP2Frame(
				streamID: id,
				payload: .data(.init(data: .byteBuffer(ByteBuffer(bytes: body)), endStream: true))
			)
		)
		try await channel.flushToBrowserSocket(socket)
		do {
			try await sent.get()
			try await data.get()
		} catch {
			throw BrowserHostFailure(message: "Control request write failed")
		}
	}

	func read(idle: Bool = false) async throws(BrowserHostFailure) {
		// A peer may be waiting for the credit queued by takeResponse(). Send it
		// before waiting for further DATA, including when its window is empty.
		try await channel.flushToBrowserSocket(socket)
		let count = try await channel.readFromBrowserSocket(socket, maximum: 4096, idle: idle)
		try requireBrowser(count > 0, "Control response truncated")
		try await channel.flushToBrowserSocket(socket)
	}

	func takeResponse() throws(BrowserHostFailure) -> BrowserEnrollmentResponse.State {
		let result = response.take(channel: channel)
		try requireBrowser(!result.invalid, "Invalid or oversized control response")
		return result
	}

	func collect() async throws(BrowserHostFailure) -> (Int, ByteBuffer) {
		var body = ByteBuffer()
		for _ in 0..<1024 {
			let result = try takeResponse()
			try requireBrowser(
				result.body.readableBytes <= 1_048_576 - body.readableBytes,
				"Control response limit"
			)
			body.writeImmutableBuffer(result.body)
			if result.ended {
				guard let status = result.status else {
					throw BrowserHostFailure(message: "Control response has no status")
				}
				return (status, body)
			}
			try await read()
		}
		throw BrowserHostFailure(message: "Control response exceeded the size limit")
	}
}
