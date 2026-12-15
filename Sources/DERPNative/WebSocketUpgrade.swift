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

/// The WebSocket client handshake (RFC 6455 section 4.1). After a verified
/// 101 response, ``WebSocketByteStream`` stays in place, so the caller's
/// socket carries raw DERP bytes, as after ``HTTPUpgrade``.
struct WebSocketUpgrade: UpgradeRequest {
	private static let guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	/// The random `Sec-WebSocket-Key`.
	let key: String
	let head: HTTPRequestHead

	init(authority: String) {
		var generator = SystemRandomNumberGenerator()
		let key = Base64.encode((0..<16).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
		self.key = key
		head = HTTPRequestHead(
			version: .http1_1,
			method: .GET,
			uri: "/derp",
			headers: HTTPHeaders([
				("Host", authority), ("Connection", "Upgrade"), ("Upgrade", "websocket"),
				("Sec-WebSocket-Version", "13"), ("Sec-WebSocket-Key", key), ("Sec-WebSocket-Protocol", "derp"),
			])
		)
	}

	/// RFC 6455 `Sec-WebSocket-Accept` for a request key.
	static func acceptValue(forKey key: String) -> String {
		Base64.encode(Array(Insecure.SHA1.hash(data: Array((key + guid).utf8))))
	}

	/// coder/websocket `verifyServerResponse`: status 101, the Upgrade and
	/// Connection tokens, the accept value, an offered subprotocol and no
	/// extension (compression is disabled).
	func verify(_ response: HTTPResponseHead) -> ConnectionError? {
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

	func framingHandlers() -> [any ChannelHandler] {
		[
			ByteToMessageHandler(WebSocketFrameDecoder(maxFrameSize: WebSocketByteStream.maximumFrameSize)),
			WebSocketFrameEncoder(),
			WebSocketByteStream(),
		]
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
