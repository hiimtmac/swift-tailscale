// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Netstack
import NIOCore
import NIOHTTP1
import NIOSSL
import NIOTLS
import Synchronization

private final class BrowserHTTPCollector: ChannelInboundHandler {
	typealias InboundIn = HTTPClientResponsePart
	struct State {
		var handshakes = 0
		var protocolName: String?
		var head: BrowserHTTPResponseHead?
		var bytes: [UInt8] = []
		var ended = false
		var invalid = false
		var error: any Error?
	}
	let state = Mutex(State())

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		let part = unwrapInboundIn(data)
		state.withLock { state in
			guard !state.ended else { state.invalid = true; return }
			switch part {
			case .head(let head):
				if head.status.code < 200 {
					if head.status.code == 101 { state.invalid = true }
					return
				}
				guard state.head == nil else { state.invalid = true; return }
				state.head = BrowserHTTPResponseHead(
					status: Int(head.status.code),
					headers: head.headers.map { BrowserHTTPHeader(name: $0.name, value: $0.value) }
				)
			case .body(let bytes):
				guard state.head != nil, bytes.readableBytes <= 65_536 - state.bytes.count else {
					state.invalid = true; return
				}
				state.bytes += bytes.readableBytesView
			case .end:
				if state.head != nil { state.ended = true }
			}
		}
	}

	func take() -> State {
		state.withLock { state in
			let result = state
			state.bytes = []
			return result
		}
	}

	func userInboundEventTriggered(
		context: ChannelHandlerContext,
		event: Any
	) {
		if let tls = event as? TLSUserEvent, case .handshakeCompleted(let protocolName) = tls {
			state.withLock {
				$0.handshakes += 1; $0.protocolName = protocolName
			}
		}
		context.fireUserInboundEventTriggered(event)
	}

	func errorCaught(
		context: ChannelHandlerContext,
		error: any Error
	) {
		state.withLock { if $0.error == nil { $0.error = error } }
		context.fireErrorCaught(error)
	}
}

/// NIO owns TLS and HTTP framing. The consumer drains at most one bounded
/// read at a time, so a slow async body callback backpressures userspace TCP.
@MainActor
final class BrowserHTTPSClient {
	private let loop: BrowserEventLoop<BrowserClock>
	private let channel: BrowserByteChannel<BrowserClock>
	private let response = BrowserHTTPCollector()
	private var flushing = false
	private let flushChanged = BrowserStateSignal()

	private enum ExchangeOutcome: Sendable {
		case uploaded
		case response(BrowserHTTPResponseHead)
	}

	private init(
		hostname: String,
		peer: String,
		port: UInt16,
		clock: BrowserClock,
		trustRoots: [String]
	) throws(any Error) {
		loop = BrowserEventLoop(clock: clock)
		channel = try BrowserByteChannel(loop: loop, remoteAddress: SocketAddress(ipAddress: peer, port: Int(port)))
		do {
			var configuration = TLSConfiguration.makeClientConfiguration()
			// NIOSSL defaults to TLS 1.0; Go's crypto/tls requires TLS 1.2.
			configuration.minimumTLSVersion = .tlsv12
			configuration.trustRoots = try .certificates(
				trustRoots.map { try NIOSSLCertificate(bytes: Array($0.utf8), format: .pem) }
			)
			configuration.applicationProtocols = ["http/1.1"]
			try channel.pipeline.syncOperations.addHandlers(
				NIOSSLClientHandler(context: NIOSSLContext(configuration: configuration), serverHostname: hostname),
				HTTPRequestEncoder(),
				ByteToMessageHandler(HTTPResponseDecoder(leftOverBytesStrategy: .dropBytes)),
				response
			)
			channel.activate()
		} catch { channel.stop(); loop.shutdown(); throw error }
	}

	private func stop() { channel.stop(); loop.shutdown() }

	/// Rejects configured roots that do not parse, before any network activity.
	static func validTrustRoots(_ roots: [String]) -> Bool {
		do {
			for root in roots { _ = try NIOSSLCertificate(bytes: Array(root.utf8), format: .pem) }
			return true
		} catch { return false }
	}

	static func stream(
		hostname: String,
		port: UInt16,
		method: BrowserHTTPMethod,
		path: String,
		headers requestHeaders: [BrowserHTTPHeader] = [],
		bodyLength: Int?,
		nextBodyChunk: @escaping @MainActor @Sendable () async throws(any Error) -> [UInt8]?,
		peer: IPAddressText,
		sender: TCPStreamSender,
		receiver: TCPStreamReceiver,
		clock: BrowserClock,
		trustRoots: [String] = BrowserPublicTrust.certificates,
		receiveHead: @escaping @MainActor @Sendable (BrowserHTTPResponseHead) async throws(any Error) -> Void,
		receiveBody: @escaping @MainActor @Sendable ([UInt8]) async throws(any Error) -> Void
	) async throws(any Error) -> BrowserHTTPResponseHead {
		let client = try BrowserHTTPSClient(
			hostname: hostname,
			peer: peer.text,
			port: port,
			clock: clock,
			trustRoots: trustRoots
		)
		defer { client.stop() }
		try await client.flush(sender)
		while client.response.state.withLock({ $0.handshakes == 0 }) {
			try await client.read(receiver)
			try await client.flush(sender)
		}
		let handshake = client.response.state.withLock { $0 }
		guard handshake.handshakes == 1, handshake.error == nil,
			handshake.protocolName == nil || handshake.protocolName == "http/1.1"
		else { throw BrowserClientError.requestFailed }
		let authority = port == 443 ? hostname : "\(hostname):\(port)"
		var headers = HTTPHeaders([("host", authority), ("connection", "close")])
		// Caller fields precede the framing field, which NIO's encoder moves
		// last for chunked uploads anyway.
		for header in requestHeaders { headers.add(name: header.name, value: header.value) }
		if let bodyLength {
			headers.add(name: "content-length", value: String(bodyLength))
		} else {
			headers.add(name: "transfer-encoding", value: "chunked")
		}
		client.channel.writeAndFlush(
			HTTPClientRequestPart.head(
				HTTPRequestHead(
					version: .http1_1,
					method: HTTPMethod(rawValue: method.rawValue),
					uri: path,
					headers: headers
				)
			),
			promise: nil
		)
		try await client.flush(sender)
		let head = try await withThrowingTaskGroup(of: ExchangeOutcome.self) { group in
			group.addTask {
				do {
					try await client.upload(bodyLength: bodyLength, nextBodyChunk: nextBodyChunk, sender: sender)
				} catch {
					if !Task.isCancelled { throw error }
				}
				return .uploaded
			}
			group.addTask {
				try await .response(
					client.download(
						sender: sender,
						receiver: receiver,
						receiveHead: receiveHead,
						receiveBody: receiveBody
					)
				)
			}
			defer { group.cancelAll() }
			while let outcome = try await group.next() {
				if case .response(let head) = outcome {
					// An early final response ends upload, including a blocked TCP
					// write. Join it before closing TLS; never repeat the producer.
					group.cancelAll()
					while !group.isEmpty { _ = try await group.next() }
					return head
				}
			}
			throw BrowserClientError.closed
		}
		// The HTTP message is complete. Teardown must not block on an
		// abandoned upload or replace a valid response with a close error.
		try Task.checkCancellation()
		return head
	}

	private func upload(
		bodyLength: Int?,
		nextBodyChunk: @escaping @MainActor @Sendable () async throws(any Error) -> [UInt8]?,
		sender: TCPStreamSender
	) async throws(any Error) {
		var uploaded = 0
		while let chunk = try await nextBodyChunk() {
			try Task.checkCancellation()
			guard !chunk.isEmpty, chunk.count <= 65_536, chunk.count <= Int.max - uploaded else {
				throw BrowserClientError.invalidRequest
			}
			if let bodyLength, chunk.count > bodyLength - uploaded { throw BrowserClientError.invalidRequest }
			uploaded += chunk.count
			channel.writeAndFlush(
				HTTPClientRequestPart.body(.byteBuffer(ByteBuffer(bytes: chunk))),
				promise: nil
			)
			try await flush(sender)
		}
		if let bodyLength, uploaded != bodyLength { throw BrowserClientError.invalidRequest }
		channel.writeAndFlush(HTTPClientRequestPart.end(nil), promise: nil)
		try await flush(sender)
	}

	private func download(
		sender: TCPStreamSender,
		receiver: TCPStreamReceiver,
		receiveHead: @escaping @MainActor @Sendable (BrowserHTTPResponseHead) async throws(any Error) -> Void,
		receiveBody: @escaping @MainActor @Sendable ([UInt8]) async throws(any Error) -> Void
	) async throws(any Error) -> BrowserHTTPResponseHead {
		var deliveredHead = false
		while true {
			try Task.checkCancellation()
			let reply = response.take()
			guard !reply.invalid, reply.error == nil else { throw BrowserClientError.requestFailed }
			if let head = reply.head, !deliveredHead {
				deliveredHead = true
				try await receiveHead(head)
			}
			if !reply.bytes.isEmpty { try await receiveBody(reply.bytes) }
			if reply.ended {
				guard let head = reply.head else { throw BrowserClientError.requestFailed }
				return head
			}
			try await read(receiver)
			// The uploader owns pending writes while it is suspended. Waiting
			// for it here would deadlock an early response to a large upload.
			if !flushing { try await flush(sender) }
		}
	}

	private func read(_ receiver: TCPStreamReceiver) async throws(any Error) {
		guard let bytes = try await receiver.receiveBytes(maximumLength: 4096) else {
			throw BrowserClientError.closed
		}
		try channel.receive(ByteBuffer(bytes: bytes))
		guard loop.run() else { throw BrowserClientError.requestFailed }
		try channel.checkError()
	}

	private func flush(_ sender: TCPStreamSender) async throws(any Error) {
		while flushing {
			try Task.checkCancellation()
			await flushChanged.wait()
		}
		try Task.checkCancellation()
		flushing = true
		defer { flushing = false; flushChanged.pulse() }
		guard loop.run() else { throw BrowserClientError.requestFailed }
		while let write = channel.takeOutbound() {
			let bytes = Array(write.bytes.readableBytesView)
			var offset = 0
			while offset < bytes.count {
				let count = try await sender.send(bytes, from: offset)
				guard count > 0 else { throw BrowserClientError.closed }
				offset += count
			}
			channel.completeOutbound(write)
			guard loop.run() else { throw BrowserClientError.requestFailed }
		}
		try channel.checkError()
	}
}
