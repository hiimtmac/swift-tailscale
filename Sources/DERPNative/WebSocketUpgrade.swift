// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// DERP over WebSocket after tailscale.com 6a92f86aceb2 feature/derpwebsocket
// (github.com/coder/websocket v1.8.15 Dial with the "derp" subprotocol and
// compression disabled, tailscale.com/net/wsconn binary messages) and
// derp/derpserver/websocket.go.
import Crypto
import DERP
import NIOCore
import NIOHTTP1
import NIOWebSocket

/// The HTTP request that upgrades a DERP connection on an open socket.
package enum DERPUpgrade: Sendable, Equatable {
	/// `Upgrade: DERP`, as every Go and Rust client sends.
	case derp
	/// A WebSocket with the `derp` subprotocol, carrying DERP's byte stream in
	/// binary messages, as browsers do. Go's opt-in `derpwebsocket` falls back
	/// to it when a proxy refuses the DERP upgrade.
	case webSocket
}

/// Event-loop-confined WebSocket client handshake (RFC 6455 section 4.1).
/// After a verified 101 response it leaves ``WebSocketByteStream`` in place,
/// so the caller's socket carries raw DERP bytes, as after ``HTTPUpgrade``.
final class WebSocketUpgrade: ChannelInboundHandler, RemovableChannelHandler {
	typealias InboundIn = HTTPClientResponsePart
	typealias OutboundOut = HTTPClientRequestPart

	private static let guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	private let authority: String
	private let key: String
	private let encoder: HTTPRequestEncoder
	private let responseDecoder: UpgradeResponseDecoder
	private let decoder: ByteToMessageHandler<UpgradeResponseDecoder>
	private let result: EventLoopPromise<HTTPTransport.Socket>
	private var completed = false
	private var requested = false
	private var accepted = false

	private init(
		authority: String,
		encoder: HTTPRequestEncoder,
		responseDecoder: UpgradeResponseDecoder,
		decoder: ByteToMessageHandler<UpgradeResponseDecoder>,
		result: EventLoopPromise<HTTPTransport.Socket>
	) {
		self.authority = authority
		var generator = SystemRandomNumberGenerator()
		key = Base64.encode((0..<16).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
		self.encoder = encoder
		self.responseDecoder = responseDecoder
		self.decoder = decoder
		self.result = result
	}

	/// Must run on the channel's event loop before activation.
	static func install(
		on channel: any Channel,
		authority: String
	) throws(ConnectionError) -> EventLoopFuture<HTTPTransport.Socket> {
		let result = channel.eventLoop.makePromise(of: HTTPTransport.Socket.self)
		let encoder = HTTPRequestEncoder()
		let responseDecoder = UpgradeResponseDecoder()
		let decoder = ByteToMessageHandler(responseDecoder)
		let handler = WebSocketUpgrade(
			authority: authority,
			encoder: encoder,
			responseDecoder: responseDecoder,
			decoder: decoder,
			result: result
		)
		do { try channel.pipeline.syncOperations.addHandlers(encoder, decoder, handler) } catch {
			result.fail(ConnectionError.io(String(describing: error)))
			throw .io(String(describing: error))
		}
		return result.futureResult
	}

	/// RFC 6455 `Sec-WebSocket-Accept` for a request key.
	static func acceptValue(forKey key: String) -> String {
		Base64.encode(Array(Insecure.SHA1.hash(data: Array((key + guid).utf8))))
	}

	func handlerAdded(context: ChannelHandlerContext) {
		if context.channel.isActive { request(context: context) }
	}

	func channelActive(context: ChannelHandlerContext) {
		request(context: context)
		context.fireChannelActive()
	}

	private func request(context: ChannelHandlerContext) {
		guard !requested else { return }
		requested = true
		let request = HTTPRequestHead(
			version: .http1_1,
			method: .GET,
			uri: "/derp",
			headers: HTTPHeaders([
				("Host", authority), ("Connection", "Upgrade"), ("Upgrade", "websocket"),
				("Sec-WebSocket-Version", "13"), ("Sec-WebSocket-Key", key), ("Sec-WebSocket-Protocol", "derp"),
			])
		)
		context.write(wrapOutboundOut(.head(request)), promise: nil)
		context.writeAndFlush(wrapOutboundOut(.end(nil)), promise: nil)
	}

	/// coder/websocket `verifyServerResponse`: status 101, the Upgrade and
	/// Connection tokens, the accept value, an offered subprotocol and no
	/// extension (compression is disabled).
	private func verify(_ response: HTTPResponseHead) -> ConnectionError? {
		guard response.status.code == 101 else { return .httpStatus(Int(response.status.code)) }
		let headers = response.headers
		func hasToken(_ name: String, _ token: String) -> Bool {
			headers[canonicalForm: name].contains { $0.lowercased() == token }
		}
		guard hasToken("Connection", "upgrade"), hasToken("Upgrade", "websocket"),
			headers.first(name: "Sec-WebSocket-Accept") == Self.acceptValue(forKey: key)
		else { return .io("WebSocket upgrade response is invalid") }
		if let subprotocol = headers.first(name: "Sec-WebSocket-Protocol"), subprotocol != "derp" {
			return .io("WebSocket subprotocol \(subprotocol) was not offered")
		}
		if headers.first(name: "Sec-WebSocket-Extensions") != nil {
			return .io("WebSocket extensions were not offered")
		}
		return nil
	}

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		guard !completed else {
			if responseDecoder.upgraded { context.fireChannelRead(data) }
			return
		}
		switch unwrapInboundIn(data) {
		case .head(let response):
			if let error = verify(response) {
				fail(error, context: context)
			} else {
				accepted = true
			}
		case .body:
			fail(.unexpectedEOF, context: context)
		case .end:
			guard accepted else {
				fail(.unexpectedEOF, context: context)
				return
			}
			responseDecoder.upgraded = true
			completed = true
			do {
				// Frames follow this handler; the raw-byte forwarding below feeds them
				// any bytes that arrived with the response.
				try context.pipeline.syncOperations.addHandlers(
					[
						ByteToMessageHandler(WebSocketFrameDecoder(maxFrameSize: WebSocketByteStream.maximumFrameSize)),
						WebSocketFrameEncoder(),
						WebSocketByteStream(),
					],
					position: .after(self)
				)
				context.pipeline.syncOperations.removeHandler(encoder, promise: nil)
				let socket = try HTTPTransport.Socket(wrappingChannelSynchronously: context.channel)
				let result = self.result
				let boundContext = NIOLoopBound(context, eventLoop: context.eventLoop)
				context.pipeline.syncOperations.removeHandler(decoder).map {
					let context = boundContext.value
					context.fireChannelReadComplete()
					context.pipeline.syncOperations.removeHandler(context: context, promise: nil)
					return socket
				}.cascade(to: result)
			} catch {
				result.fail(ConnectionError.io(String(describing: error)))
				context.close(promise: nil)
			}
		}
	}

	func channelInactive(context: ChannelHandlerContext) {
		fail(.unexpectedEOF, context: context)
		context.fireChannelInactive()
	}

	func errorCaught(
		context: ChannelHandlerContext,
		error: any Error
	) {
		if responseDecoder.upgraded {
			context.fireErrorCaught(error)
		} else {
			fail(.io(String(describing: error)), context: context)
		}
	}

	private func fail(
		_ error: ConnectionError,
		context: ChannelHandlerContext
	) {
		guard !completed else { return }
		completed = true
		result.fail(error)
		context.close(promise: nil)
	}
}

/// DERP's byte stream in WebSocket binary messages, as tailscale.com/net/wsconn
/// `NetConn` with `MessageBinary`: inbound binary and continuation payloads in
/// order, outbound bytes as masked binary messages. Pings are answered, a
/// close frame or text message ends the connection.
final class WebSocketByteStream: ChannelDuplexHandler, RemovableChannelHandler {
	typealias InboundIn = WebSocketFrame
	typealias InboundOut = ByteBuffer
	typealias OutboundIn = ByteBuffer
	typealias OutboundOut = WebSocketFrame

	/// Inbound frames up to 1 MiB; DERP frames are at most 64 KiB.
	static let maximumFrameSize = 1 << 20
	/// Outbound messages stay below coder/websocket's default 32,768-byte read
	/// limit, which the derper's WebSocket keeps.
	static let maximumMessageSize = 16384

	private var closing = false

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		let frame = unwrapInboundIn(data)
		switch frame.opcode {
		case .binary, .continuation:
			let payload = frame.unmaskedData
			if payload.readableBytes > 0 { context.fireChannelRead(wrapInboundOut(payload)) }
		case .ping:
			let pong = WebSocketFrame(fin: true, opcode: .pong, maskKey: .random(), data: frame.unmaskedData)
			context.writeAndFlush(wrapOutboundOut(pong), promise: nil)
		case .pong:
			break
		case .connectionClose:
			close(context: context, code: nil)
		default:
			// Text and reserved opcodes: wsconn's binary NetConn fails the read.
			close(context: context, code: .unacceptableData)
		}
	}

	func write(
		context: ChannelHandlerContext,
		data: NIOAny,
		promise: EventLoopPromise<Void>?
	) {
		var bytes = unwrapOutboundIn(data)
		guard bytes.readableBytes > Self.maximumMessageSize else {
			let frame = WebSocketFrame(fin: true, opcode: .binary, maskKey: .random(), data: bytes)
			context.write(wrapOutboundOut(frame), promise: promise)
			return
		}
		while bytes.readableBytes > 0 {
			let chunk = bytes.readSlice(length: min(Self.maximumMessageSize, bytes.readableBytes))!
			let frame = WebSocketFrame(fin: true, opcode: .binary, maskKey: .random(), data: chunk)
			context.write(wrapOutboundOut(frame), promise: bytes.readableBytes == 0 ? promise : nil)
		}
	}

	private func close(
		context: ChannelHandlerContext,
		code: WebSocketErrorCode?
	) {
		guard !closing else { return }
		closing = true
		var data = context.channel.allocator.buffer(capacity: 2)
		if let code { data.write(webSocketErrorCode: code) }
		let frame = WebSocketFrame(fin: true, opcode: .connectionClose, maskKey: .random(), data: data)
		let channel = context.channel
		context.writeAndFlush(wrapOutboundOut(frame)).whenComplete { _ in channel.close(promise: nil) }
	}
}

/// RFC 4648 base64 with padding, for the WebSocket key and accept values.
package enum Base64 {
	package static func encode(_ bytes: [UInt8]) -> String {
		let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8)
		var output: [UInt8] = []
		output.reserveCapacity((bytes.count + 2) / 3 * 4)
		var index = 0
		while index < bytes.count {
			let count = min(3, bytes.count - index)
			var word = 0
			// Pack up to three bytes into 24 bits, then emit 6-bit groups, padding with =.
			for offset in 0..<3 { word = word << 8 | (offset < count ? Int(bytes[index + offset]) : 0) }
			for offset in 0..<4 {
				output.append(offset <= count ? alphabet[(word >> (18 - 6 * offset)) & 63] : UInt8(ascii: "="))
			}
			index += 3
		}
		return String(decoding: output, as: UTF8.self)
	}
}
