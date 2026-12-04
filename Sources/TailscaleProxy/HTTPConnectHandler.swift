// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOHTTP1
import Tailscale

/// NIO owns HTTP framing and syntax. This handler selects the bounded CONNECT
/// subset, then removes the decoder so TLS/application bytes remain opaque.
final class HTTPConnectHandler: ChannelInboundHandler, RemovableChannelHandler, Sendable {
	typealias InboundIn = HTTPServerRequestPart
	typealias InboundOut = ProxyMessage

	enum State { case head, request(ProxyDestination), tunnel, rejected }
	let state: NIOLoopBoundBox<State>
	let credentials: ProxyCredentials
	let limit: HTTPHandshakeLimit
	let decoder: NIOLoopBound<ByteToMessageHandler<HTTPRequestDecoder>>

	init(
		channel: any Channel,
		credentials: ProxyCredentials,
		limit: HTTPHandshakeLimit,
		decoder: ByteToMessageHandler<HTTPRequestDecoder>
	) {
		state = .makeBoxSendingValue(.head, eventLoop: channel.eventLoop)
		self.credentials = credentials
		self.limit = limit
		self.decoder = NIOLoopBound(decoder, eventLoop: channel.eventLoop)
	}

	static func install(
		on channel: any Channel,
		credentials: ProxyCredentials
	) throws(any Error) {
		var limits = NIOHTTPDecoderLimitConfiguration()
		limits.maxHeaderFieldSize = 2048
		limits.maxHeaderListSize = 8192
		limits.maxHeaderFieldCount = 32
		let decoder = ByteToMessageHandler(
			HTTPRequestDecoder(leftOverBytesStrategy: .forwardBytes, limitConfiguration: limits),
			// The separate limit enforces 8 KiB of headers. After CONNECT,
			// NIO temporarily retains up to one 16 KiB socket read of tunnel
			// payload until its deferred decoder removal forwards those bytes.
			maximumBufferSize: 16_384
		)
		let limit = HTTPHandshakeLimit(eventLoop: channel.eventLoop)
		try channel.pipeline.syncOperations.addHandler(limit)
		try channel.pipeline.syncOperations.addHandler(decoder)
		try channel.pipeline.syncOperations.addHandler(
			Self(channel: channel, credentials: credentials, limit: limit, decoder: decoder)
		)
	}

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		switch state.value {
		case .rejected: return
		case .tunnel: return
		case .head, .request:
			switch unwrapInboundIn(data) {
			case .head(let head):
				do {
					state.value = try .request(destination(head))
				} catch {
					reject(context: context, status: error.status)
				}
			case .body:
				reject(context: context, status: "400 Bad Request")
			case .end:
				guard case .request(let destination) = state.value else { return }
				state.value = .tunnel
				context.fireChannelRead(wrapInboundOut(.connect(destination)))
				do {
					try context.pipeline.syncOperations.addHandler(ProxyByteHandler(), position: .after(self))
					context.pipeline.syncOperations.removeHandler(self, promise: nil)
					context.pipeline.syncOperations.removeHandler(decoder.value).assumeIsolated().whenComplete {
						result in
						switch result {
						case .success: self.limit.handoffComplete()
						case .failure(let error):
							// The tunnel cannot start with the decoder still installed, and
							// the held client EOF would never be released: close instead.
							context.fireErrorCaught(error)
							context.channel.close(promise: nil)
						}
					}
				} catch {
					context.fireErrorCaught(error)
				}
			}
		}
	}

	func errorCaught(
		context: ChannelHandlerContext,
		error: any Error
	) {
		if case .tunnel = state.value {
			context.fireErrorCaught(error)
		} else {
			reject(context: context, status: "400 Bad Request")
		}
	}

	private func reject(
		context: ChannelHandlerContext,
		status: String
	) {
		if case .rejected = state.value { return }
		state.value = .rejected
		context.fireChannelRead(wrapInboundOut(.reject(ProxyProtocol.httpFailure(status: status))))
	}

	private func destination(_ head: HTTPRequestHead) throws(Rejection) -> ProxyDestination {
		guard head.method == .CONNECT else { throw Rejection(status: "405 Method Not Allowed") }
		let authorization = head.headers["proxy-authorization"]
		guard authorization.count == 1 else { throw Rejection(status: "407 Proxy Authentication Required") }
		let fields = authorization[0].split(separator: " ", omittingEmptySubsequences: true)
		guard fields.count == 2, fields[0].lowercased() == "basic", credentials.accepts(basicToken: String(fields[1]))
		else {
			throw Rejection(status: "407 Proxy Authentication Required")
		}
		guard head.version == .http1_1,
			head.headers["host"].count == 1,
			!head.headers.contains(name: "content-length"), !head.headers.contains(name: "transfer-encoding"),
			head.uri.utf8.count <= 512,
			// Bytes 47, 64, 35, 63, 37, 92: '/', '@', '#', '?', '%' and '\'.
			!head.uri.utf8.contains(where: { $0 <= 32 || $0 >= 127 || [47, 64, 35, 63, 37, 92].contains($0) })
		else { throw Rejection(status: "400 Bad Request") }
		let host: String
		let portText: Substring
		if head.uri.hasPrefix("[") {
			guard let end = head.uri.firstIndex(of: "]"), head.uri[head.uri.index(after: end)...].hasPrefix(":") else {
				throw Rejection(status: "400 Bad Request")
			}
			host = String(head.uri[head.uri.index(after: head.uri.startIndex)..<end])
			portText = head.uri[head.uri.index(end, offsetBy: 2)...]
			let address: IPAddress
			do {
				address = try IPAddress(host)
			} catch {
				throw Rejection(status: "400 Bad Request")
			}
			guard !address.isIPv4 else { throw Rejection(status: "400 Bad Request") }
		} else if let lastColon = head.uri.lastIndex(of: ":"), head.uri[..<lastColon].contains(":") {
			// Apple URLSession (iOS/macOS 27) sends an IPv6 target unbracketed, as
			// `CONNECT fd7a::1:443` with a matching Host. CONNECT requires a port, so
			// the final field is the port and the remainder must be a whole IPv6
			// address. See `Sources/TailscaleProxy/TailscaleProxy.docc/ProxyProtocols.md`.
			host = String(head.uri[..<lastColon])
			portText = head.uri[head.uri.index(after: lastColon)...]
			let address: IPAddress
			do {
				address = try IPAddress(host)
			} catch {
				throw Rejection(status: "400 Bad Request")
			}
			guard !address.isIPv4 else { throw Rejection(status: "400 Bad Request") }
		} else {
			let parts = head.uri.split(separator: ":", omittingEmptySubsequences: false)
			guard parts.count == 2, !parts[0].isEmpty, !parts[0].contains("["), !parts[0].contains("]") else {
				throw Rejection(status: "400 Bad Request")
			}
			host = String(parts[0])
			portText = parts[1]
		}
		guard !portText.isEmpty, portText.utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }), let port = UInt16(portText),
			port > 0
		else {
			throw Rejection(status: "400 Bad Request")
		}
		// AHC (1.36.2 through 1.37.0) deliberately emits a Host without the
		// target port. The CONNECT authority remains the only dialing authority;
		// reject a contradictory host while accepting that reviewed spelling.
		let headerHost = head.headers["host"][0].lowercased()
		let bareHost = host.contains(":") ? "[\(host)]" : host
		guard headerHost == head.uri.lowercased() || headerHost == bareHost.lowercased() else {
			throw Rejection(status: "400 Bad Request")
		}
		return ProxyDestination(host: host, port: port)
	}

	private struct Rejection: Error {
		let status: String
	}
}
