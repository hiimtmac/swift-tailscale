// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// HTTP CONNECT after tailscale.com 6a92f86aceb2 derp/derphttp/derphttp_client.go
// (dialNodeUsingProxy); SOCKS5 after golang.org/x/net v0.62.0 internal/socks
// (Dialer.connect, UsernamePassword.Authenticate).
import BART
import Control
package import NIOCore

/// Why a proxy did not open a tunnel.
package enum ProxyError: Error, Equatable, Sendable {
	/// A CONNECT response other than 200, with its status code.
	case connectStatus(Int)
	case socksReply(UInt8)
	case socksAuthentication
	case malformedResponse
	case unexpectedEOF
	/// The target or credentials cannot be expressed in the proxy protocol.
	case invalidRequest
}

/// The tunnel a proxy is asked to open.
package enum ProxyRequest: Sendable {
	/// `CONNECT host:port` with an optional `Proxy-Authorization` value.
	case connect(target: String, authorization: String?)
	/// SOCKS5 CONNECT to a name or address, with optional RFC 1929 credentials.
	case socks5(host: String, port: Int, username: String?, password: String?)
}

/// Opens a tunnel through a proxy on a channel connected to it, then removes
/// itself so the caller can install TLS to the real server. Event-loop
/// confined. The proxy must not send tunnel bytes before the client speaks
/// (TLS clients speak first), so any bytes after the handshake are an error.
final class ProxyHandshake: ChannelInboundHandler, RemovableChannelHandler {
	typealias InboundIn = ByteBuffer
	typealias OutboundOut = ByteBuffer

	typealias Kind = ProxyRequest

	private enum Stage {
		case connectResponse
		case socksMethod
		case socksAuthentication
		case socksReply
		case done
	}

	/// Go's http.ReadResponse limits a header block; 64 KiB is generous.
	private static let maximumHeaderBytes = 65536

	private let kind: Kind
	private let result: EventLoopPromise<Void>
	private var stage: Stage
	private var buffer = ByteBuffer()
	private var started = false

	private init(
		kind: Kind,
		result: EventLoopPromise<Void>
	) {
		self.kind = kind
		self.result = result
		switch kind {
		case .connect: stage = .connectResponse
		case .socks5: stage = .socksMethod
		}
	}

	/// Event-loop-only. The future completes once the tunnel is open and the
	/// handler is gone.
	static func install(
		on channel: any Channel,
		_ kind: Kind
	) throws -> EventLoopFuture<Void> {
		let promise = channel.eventLoop.makePromise(of: Void.self)
		let handler = ProxyHandshake(kind: kind, result: promise)
		do { try channel.pipeline.syncOperations.addHandler(handler) } catch {
			// The channel closed first; an unsettled promise traps in debug builds.
			promise.fail(error)
			throw error
		}
		return promise.futureResult
	}

	func handlerAdded(context: ChannelHandlerContext) {
		if context.channel.isActive { start(context: context) }
	}

	func channelActive(context: ChannelHandlerContext) {
		start(context: context)
		context.fireChannelActive()
	}

	private func start(context: ChannelHandlerContext) {
		guard !started else { return }
		started = true
		var request = context.channel.allocator.buffer(capacity: 256)
		switch kind {
		case .connect(let target, let authorization):
			// Go writes exactly this request line and headers.
			request.writeString("CONNECT \(target) HTTP/1.1\r\nHost: \(target)\r\n")
			if let authorization { request.writeString("Proxy-Authorization: \(authorization)\r\n") }
			request.writeString("\r\n")
		case .socks5(_, _, let username, _):
			// x/net offers username/password only with credentials.
			// RFC 1928: version 5, method count, methods (0 none, 2 username/password).
			request.writeBytes(username == nil ? [5, 1, 0] : [5, 2, 0, 2])
		}
		context.writeAndFlush(wrapOutboundOut(request), promise: nil)
	}

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		guard stage != .done else { return }
		var bytes = unwrapInboundIn(data)
		buffer.writeBuffer(&bytes)
		do {
			try advance(context: context)
		} catch {
			fail(error, context: context)
		}
	}

	private func advance(context: ChannelHandlerContext) throws(ProxyError) {
		while stage != .done {
			switch stage {
			case .connectResponse:
				guard let status = try connectStatus() else { return }
				guard status == 200 else { throw .connectStatus(status) }
				try finish(context: context)
			case .socksMethod:
				guard let reply = buffer.readBytes(length: 2) else { return }
				guard reply[0] == 5 else { throw .malformedResponse }
				switch (reply[1], kind) {
				case (0, _):
					try sendSOCKSRequest(context: context)
				case (2, .socks5(_, _, let username?, let password)):
					let name = Array(username.utf8)
					let secret = Array((password ?? "").utf8)
					guard !name.isEmpty, name.count <= 255, secret.count <= 255 else {
						throw .invalidRequest
					}
					var request = context.channel.allocator.buffer(capacity: 3 + name.count + secret.count)
					// RFC 1929: subnegotiation version 1, length-prefixed name and password.
					request.writeBytes([1, UInt8(name.count)] + name + [UInt8(secret.count)] + secret)
					context.writeAndFlush(wrapOutboundOut(request), promise: nil)
					stage = .socksAuthentication
				default:
					throw .socksAuthentication
				}
			case .socksAuthentication:
				guard let reply = buffer.readBytes(length: 2) else { return }
				guard reply[0] == 1, reply[1] == 0 else { throw .socksAuthentication }
				try sendSOCKSRequest(context: context)
			case .socksReply:
				guard let header = buffer.getBytes(at: buffer.readerIndex, length: 4) else { return }
				guard header[0] == 5 else { throw .malformedResponse }
				guard header[1] == 0 else { throw .socksReply(header[1]) }
				guard header[2] == 0 else { throw .malformedResponse }
				let addressLength: Int
				// RFC 1928 ATYP: 1 IPv4, 3 domain name, 4 IPv6.
				switch header[3] {
				case 1: addressLength = 4
				case 4: addressLength = 16
				case 3:
					guard let length = buffer.getInteger(at: buffer.readerIndex + 4, as: UInt8.self) else { return }
					addressLength = 1 + Int(length)
				default: throw .malformedResponse
				}
				guard buffer.readableBytes >= 4 + addressLength + 2 else { return }
				buffer.moveReaderIndex(forwardBy: 4 + addressLength + 2)
				try finish(context: context)
			case .done:
				return
			}
		}
	}

	/// The status of a complete response header block, or nil while incomplete.
	private func connectStatus() throws(ProxyError) -> Int? {
		let view = buffer.readableBytesView
		guard let end = Self.headerEnd(view) else {
			if view.count > Self.maximumHeaderBytes { throw .malformedResponse }
			return nil
		}
		let header = buffer.readString(length: end) ?? ""
		guard let line = header.split(separator: "\r\n", omittingEmptySubsequences: false).first else {
			throw .malformedResponse
		}
		let fields = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
		guard fields.count >= 2, fields[0].hasPrefix("HTTP/1."), fields[1].count == 3,
			let status = Int(fields[1])
		else { throw .malformedResponse }
		return status
	}

	private static func headerEnd(_ bytes: ByteBufferView) -> Int? {
		var index = bytes.startIndex
		while index + 3 < bytes.endIndex {
			if bytes[index] == 13, bytes[index + 1] == 10, bytes[index + 2] == 13, bytes[index + 3] == 10 {
				return index + 4 - bytes.startIndex
			}
			index += 1
		}
		return nil
	}

	private func sendSOCKSRequest(context: ChannelHandlerContext) throws(ProxyError) {
		guard case .socks5(let host, let port, _, _) = kind, (0...65535).contains(port) else {
			throw .invalidRequest
		}
		var request = context.channel.allocator.buffer(capacity: 22 + host.utf8.count)
		// RFC 1928: version 5, CONNECT, reserved.
		request.writeBytes([5, 1, 0])
		// Go `net.ParseIP`: addresses as such, anything else as a name the proxy resolves.
		if let address = try? IPAddressText(host), address.zone.isEmpty {
			switch address.address {
			case .v4(let bytes):
				request.writeInteger(UInt8(1))
				for index in 0..<4 { request.writeInteger(bytes[index]) }
			case .v6(let bytes):
				request.writeInteger(UInt8(4))
				for index in 0..<16 { request.writeInteger(bytes[index]) }
			}
		} else {
			let name = Array(host.utf8)
			guard name.count <= 255 else { throw .invalidRequest }
			request.writeBytes([3, UInt8(name.count)] + name)
		}
		request.writeInteger(UInt16(port))
		context.writeAndFlush(wrapOutboundOut(request), promise: nil)
		stage = .socksReply
	}

	private func finish(context: ChannelHandlerContext) throws(ProxyError) {
		guard buffer.readableBytes == 0 else { throw .malformedResponse }
		stage = .done
		context.pipeline.syncOperations.removeHandler(self, promise: nil)
		result.succeed()
	}

	/// A handler added while the channel is closing misses `channelInactive`.
	func handlerRemoved(context: ChannelHandlerContext) {
		fail(.unexpectedEOF, context: context)
	}

	func channelInactive(context: ChannelHandlerContext) {
		fail(.unexpectedEOF, context: context)
		context.fireChannelInactive()
	}

	func errorCaught(
		context: ChannelHandlerContext,
		error: any Error
	) {
		if stage == .done {
			context.fireErrorCaught(error)
		} else {
			fail((error as? ProxyError) ?? .unexpectedEOF, context: context)
		}
	}

	private func fail(
		_ error: ProxyError,
		context: ChannelHandlerContext
	) {
		guard stage != .done else { return }
		stage = .done
		result.fail(error)
		context.close(promise: nil)
	}
}
