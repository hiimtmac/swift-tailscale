// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ControlNative
package import NIOCore
import NIOHTTP1
import NIOPosix

/// Port mapping over the host's own sockets.
package struct NativePortMappingTransport<C: Clock<Duration>>: PortMappingTransport {
	private let clock: C
	/// Replies kept from one exchange. Every device on the network can answer a search.
	private static var maximumReplies: Int { 64 }

	package init(clock: C) {
		self.clock = clock
	}

	private enum Event: Sendable {
		case reply(Datagram)
		case settled
		case finished
	}

	package func exchange(
		_ requests: [Datagram],
		for duration: Duration,
		settling: Duration,
		until isComplete: @escaping @Sendable ([Datagram]) -> Bool
	) async -> [Datagram] {
		let deadline = clock.now.advanced(by: duration)
		do {
			let channel = try await Self.bootstrap.bind(host: "0.0.0.0", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel<Datagram, Datagram>(wrappingChannelSynchronously: channel)
				}
			}
			return try await channel.executeThenClose { inbound, outbound in
				// Datagrams the host cannot route fail alone and count as lost.
				try await outbound.write(contentsOf: requests)
				let (events, continuation) = AsyncStream<Event>.makeStream()
				return await withTaskGroup(of: Void.self) { group in
					defer { group.cancelAll() }
					group.addTask {
						// Bounded here, so a flood cannot queue more than is kept.
						do {
							for try await datagram in inbound.prefix(Self.maximumReplies) {
								continuation.yield(.reply(datagram))
							}
						} catch {
							// A failed or closed socket only ends the wait early.
						}
						continuation.yield(.finished)
					}
					group.addTask {
						// Cancellation or a failed clock ends the wait like the deadline;
						// the mapper's own wait on the same clock reports a failure.
						try? await clock.sleep(until: deadline, tolerance: nil)
						continuation.yield(.finished)
					}
					var replies: [Datagram] = []
					var settled = settling == .zero
					for await event in events {
						switch event {
						case .finished: return replies
						case .settled: settled = true
						case .reply(let datagram):
							if replies.isEmpty, !settled {
								group.addTask {
									// As above: any end of this sleep ends settling.
									try? await clock.sleep(for: settling)
									continuation.yield(.settled)
								}
							}
							replies.append(datagram)
						}
						if settled, isComplete(replies) { return replies }
					}
					return replies
				}
			}
		} catch {
			// Without a socket there is no gateway to talk to.
			return []
		}
	}

	package func send(_ datagram: Datagram) async {
		// NIO futures complete regardless of task cancellation. Best effort: an
		// unreleased mapping expires with its lease.
		do {
			let channel = try await Self.bootstrap.bind(host: "0.0.0.0", port: 0).get()
			// A failed write still closes the channel.
			try? await channel.writeAndFlush(datagram).get()
			try await channel.close()
		} catch {
			// As above: the lease expires.
		}
	}

	package func response(
		to request: PortMappingHTTPRequest,
		timeout: Duration
	) async -> PortMappingHTTPResponse? {
		let deadline = clock.now.advanced(by: timeout)
		return await withTaskGroup(of: PortMappingHTTPResponse?.self) { group in
			defer { group.cancelAll() }
			// A refused, malformed or cancelled exchange gives no response: the caller
			// tries the next device either way, and checks its own cancellation.
			group.addTask { try? await Self.exchange(request) }
			group.addTask {
				try? await clock.sleep(until: deadline, tolerance: nil)
				return nil
			}
			return await group.next() ?? nil
		}
	}

	package func deliver(_ request: PortMappingHTTPRequest) async -> PortMappingHTTPResponse? {
		// A socket limit rather than the injected clock, so it holds while the
		// owning task is cancelled.
		let limit = TimeAmount.seconds(1)
		let group = MultiThreadedEventLoopGroup.singleton.next()
		let response = group.makePromise(of: PortMappingHTTPResponse?.self)
		do {
			let channel = try await ClientBootstrap(group: group)
				.connectTimeout(limit)
				.channelInitializer { channel in
					channel.eventLoop.makeCompletedFuture {
						try channel.pipeline.syncOperations.addHTTPClientHandlers()
						try channel.pipeline.syncOperations.addHandler(ResponseCollector(promise: response))
					}
				}
				.connect(to: request.url.socketAddress)
				.get()
			let timeout = channel.eventLoop.scheduleTask(in: limit) { channel.close(promise: nil) }
			for part in request.parts { channel.write(part, promise: nil) }
			channel.flush()
			// Every way the exchange can end closes the channel, whatever its error.
			try? await channel.closeFuture.get()
			timeout.cancel()
		} catch {
			// An unreachable gateway gives no response.
		}
		// Has no effect once the collector has a response.
		response.succeed(nil)
		// The promise is only ever succeeded.
		return try? await response.futureResult.get()
	}

	private static var bootstrap: DatagramBootstrap {
		DatagramBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.channelOption(.recvAllocator, value: FixedSizeRecvByteBufferAllocator(capacity: 2048))
	}

	private static func exchange(_ request: PortMappingHTTPRequest) async throws -> PortMappingHTTPResponse? {
		// The caller owns the deadline, as in `HostDNS.withConnection`.
		let connected = try ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.connectTimeout(.nanoseconds(.max))
			.channelInitializer { channel in
				channel.eventLoop.makeCompletedFuture {
					try channel.pipeline.syncOperations.addHTTPClientHandlers()
				}
			}
			.connect(to: request.url.socketAddress)
		let connection = try await withTaskCancellationHandler {
			try await connected.getAbandoningOnCancel()
		} onCancel: {
			connected.whenSuccess { $0.close(promise: nil) }
		}
		let channel = try await connection.eventLoop.submit {
			try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(wrappingChannelSynchronously: connection)
		}.get()
		return try await channel.executeThenClose { inbound, outbound in
			try await outbound.write(contentsOf: request.parts)
			var status: Int?
			var body: [UInt8] = []
			for try await part in inbound {
				switch part {
				case .head(let head):
					// Skip informational responses.
					if head.status.code >= 200 { status = Int(head.status.code) }
				case .body(let bytes):
					guard body.count + bytes.readableBytes <= XMLElement.maximumBytes else { return nil }
					body += bytes.readableBytesView
				case .end:
					if let status { return PortMappingHTTPResponse(status: status, body: body) }
				}
			}
			return nil
		}
	}
}

/// Collects a delivered request's response, then closes the connection.
private final class ResponseCollector: ChannelInboundHandler {
	typealias InboundIn = HTTPClientResponsePart
	private let promise: EventLoopPromise<PortMappingHTTPResponse?>
	private var status: Int?
	private var body: [UInt8] = []

	init(promise: EventLoopPromise<PortMappingHTTPResponse?>) {
		self.promise = promise
	}

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		switch unwrapInboundIn(data) {
		case .head(let head):
			// Skip informational responses.
			if head.status.code >= 200 { status = Int(head.status.code) }
		case .body(let bytes):
			guard body.count + bytes.readableBytes <= XMLElement.maximumBytes else {
				// Settled first: closing makes the decoder end the partial body.
				promise.succeed(nil)
				context.close(promise: nil)
				return
			}
			body += bytes.readableBytesView
		case .end:
			guard let status else { return }
			promise.succeed(PortMappingHTTPResponse(status: status, body: body))
			context.close(promise: nil)
		}
	}

	func errorCaught(
		context: ChannelHandlerContext,
		error: any Error
	) {
		context.close(promise: nil)
	}
}

extension PortMappingHTTPRequest {
	fileprivate var parts: [HTTPClientRequestPart] {
		var headers = HTTPHeaders([("Host", url.authority), ("Connection", "close")])
		guard let action else {
			return [
				.head(HTTPRequestHead(version: .http1_1, method: .GET, uri: url.target, headers: headers)), .end(nil),
			]
		}
		headers.add(name: "SOAPAction", value: action.header)
		headers.add(name: "Content-Type", value: "text/xml; charset=\"utf-8\"")
		// Some routers do not accept a chunked request.
		headers.add(name: "Content-Length", value: String(action.body.count))
		return [
			.head(HTTPRequestHead(version: .http1_1, method: .POST, uri: url.target, headers: headers)),
			.body(.byteBuffer(ByteBuffer(bytes: action.body))), .end(nil),
		]
	}
}

extension UPnPURL {
	fileprivate var socketAddress: SocketAddress {
		get throws { try SocketAddress(ipAddress: host, port: Int(port)) }
	}
}
