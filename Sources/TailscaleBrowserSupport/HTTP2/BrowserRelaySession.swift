// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Dataplane
import DERP
import Keys
import NIOCore
import Transport

/// One authenticated DERP socket with one reader and one joined writer. All
/// packet and Ping-response producers use the same bounded queue so frames
/// cannot interleave while a browser send is suspended on backpressure.
@MainActor
final class BrowserRelaySession {
	private struct Write {
		let bytes: ByteBuffer
		let completion: AsyncStream<Bool>.Continuation
	}
	private let socket: Int
	private var pending: ByteBuffer
	private let wakes: AsyncStream<Void>
	private let signal: AsyncStream<Void>.Continuation
	private var queue: [Write] = []
	private var active: Write?
	private var queuedBytes = 0
	private var writerRunning = false
	private var reading = false
	private var stopped = false

	private init(
		socket: Int,
		pending: ByteBuffer
	) {
		self.socket = socket
		self.pending = pending
		(wakes, signal) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
	}

	static func open(
		url: String,
		key: consuming NodeKeyPair,
		preferred: Bool
	) async throws(BrowserHostFailure) -> BrowserRelaySession {
		let socket = try await BrowserCoreHost.transport.open(url, subprotocol: "derp")
		do {
			let pending = try await BrowserDERPTransport.authenticate(socket, key: key)
			var note = ByteBuffer()
			let body: InlineArray<1, UInt8> = [preferred ? 1 : 0]
			try Codec.encode(type: .notePreferred, body: body.span.bytes, to: &note)
			try await BrowserDERPTransport.write(socket, note)
			return BrowserRelaySession(socket: socket, pending: pending)
		} catch {
			BrowserCoreHost.transport.release(socket)
			throw BrowserHostFailure(message: "Browser DERP authentication failed")
		}
	}

	func stop() {
		guard !stopped else { return }
		stopped = true
		BrowserCoreHost.transport.release(socket)
		signal.finish()
		active?.completion.finish()
		active = nil
		for write in queue { write.completion.finish() }
		queue.removeAll()
		queuedBytes = 0
	}

	func send(
		to destination: NodePublicKey,
		bytes: [UInt8]
	) async throws(BrowserHostFailure) {
		do {
			var frame = ByteBuffer()
			try PacketCodec.encode(to: destination, payload: bytes.span.bytes, into: &frame)
			try await write(frame)
		} catch { throw BrowserHostFailure(message: "Browser DERP packet write failed") }
	}

	private func write(_ bytes: ByteBuffer) async throws(BrowserHostFailure) {
		try requireBrowser(!stopped && !Task.isCancelled, "Browser DERP connection closed")
		try requireBrowser(
			queue.count + (active == nil ? 0 : 1) < 128 && bytes.readableBytes <= 1_048_576 - queuedBytes,
			"Browser DERP queue limit"
		)
		let (completed, completion) = AsyncStream<Bool>.makeStream(bufferingPolicy: .bufferingOldest(1))
		queue.append(Write(bytes: bytes, completion: completion))
		queuedBytes += bytes.readableBytes
		signal.yield()
		var iterator = completed.makeAsyncIterator()
		let sent = await iterator.next()
		try requireBrowser(sent == true && !Task.isCancelled, "Browser DERP write stopped")
	}

	func runWriter() async throws(BrowserHostFailure) {
		try requireBrowser(!writerRunning && !stopped, "Browser DERP writer already running or closed")
		writerRunning = true
		defer { stop() }
		var iterator = wakes.makeAsyncIterator()
		while !stopped, !Task.isCancelled {
			if queue.isEmpty {
				guard await iterator.next() != nil else { return }
				continue
			}
			let item = queue.removeFirst()
			active = item
			do { try await BrowserDERPTransport.write(socket, item.bytes) } catch {
				throw BrowserHostFailure(message: "Browser DERP writer failed")
			}
			guard !stopped else { return }
			queuedBytes -= item.bytes.readableBytes
			active = nil
			item.completion.yield(true)
			item.completion.finish()
		}
	}

	func receive() async throws(BrowserHostFailure) -> ReceivedPacket {
		try requireBrowser(!reading && !stopped, "Concurrent or closed browser DERP read")
		reading = true
		var buffered = pending
		defer { pending = buffered; reading = false }
		do {
			var controls = 0
			while !stopped, !Task.isCancelled {
				guard let frame = try Codec.decode(from: &buffered) else {
					try await BrowserDERPTransport.read(socket, into: &buffered, idle: true)
					continue
				}
				switch PacketCodec.receive(frame) {
				case .packet(let packet): return packet
				case .pong(let payload):
					var pong = ByteBuffer()
					try Codec.encode(type: .pong, body: payload.span.bytes, to: &pong)
					try await write(pong)
				case .ignore: break
				}
				controls += 1
				if controls == 64 { await Task.yield(); controls = 0 }
			}
			throw BrowserChannelError.closed
		} catch { throw BrowserHostFailure(message: "Browser DERP reader stopped or failed") }
	}
}
