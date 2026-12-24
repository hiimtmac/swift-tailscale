// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// tailscale.com v1.106.3: a resolver that no tailnet route covers is dialed
// with the host's sockets (net/tsdial dialer.go SystemDial, reached from the
// forwarder's UserDial when UseNetstackForIP is false), and a name that no
// route covers falls back to the host resolver (tsnet dns_lookup.go
// hostLookup, net.DefaultResolver).
package import DNS
package import NIOCore
import NIOPosix
import Synchronization

/// Why a host-socket exchange failed.
package enum HostDNSError: Error, Equatable {
	/// The socket could not be opened, connected or used, or the connection
	/// ended early.
	case io
	case cancelled
}

/// DNS over the host's own sockets, for resolvers outside the tailnet.
package enum HostDNS {
	/// Sends `query` from an ephemeral host UDP socket and returns the first
	/// reply from `remote` that answers it. Datagrams from another address,
	/// with another ID or question, or too long for the receive buffer are
	/// skipped, as on the tailnet path. Waits for the caller's limit.
	package static func udp(
		_ query: DNSQuery,
		to remote: SocketAddress
	) async throws(HostDNSError) -> DNSResponse {
		do {
			let channel = try await DatagramBootstrap(group: MultiThreadedEventLoopGroup.singleton)
				.channelOption(
					ChannelOptions.recvAllocator,
					value: FixedSizeRecvByteBufferAllocator(capacity: Int(DNSQuery.udpPayloadSize) + 512)
				)
				.bind(host: remote.protocol == .inet6 ? "::" : "0.0.0.0", port: 0) { channel in
					channel.eventLoop.makeCompletedFuture {
						try NIOAsyncChannel<AddressedEnvelope<ByteBuffer>, AddressedEnvelope<ByteBuffer>>(
							wrappingChannelSynchronously: channel
						)
					}
				}
			return try await channel.executeThenClose { inbound, outbound in
				try await outbound.write(AddressedEnvelope(remoteAddress: remote, data: ByteBuffer(bytes: query.bytes)))
				// Cancellation ends the inbound sequence.
				for try await envelope in inbound where envelope.remoteAddress == remote {
					if let reply = try? DNSResponse(Array(envelope.data.readableBytesView), answering: query) {
						return reply
					}
				}
				throw HostDNSError.io
			}
		} catch {
			throw Task.isCancelled ? .cancelled : .io
		}
	}

	/// Runs `body` over a host TCP connection to `remote`, closing it on
	/// return.
	package static func withConnection<R: Sendable>(
		to remote: SocketAddress,
		_ body: @Sendable (HostDNSStream) async throws(DNSExchangeError<HostDNSError>) -> R
	) async throws(DNSExchangeError<HostDNSError>) -> R {
		let channel: NIOAsyncChannel<ByteBuffer, ByteBuffer>
		do {
			// The caller owns the deadline. NIO's async connect ignores task
			// cancellation, so a connect to a silent resolver would hold a race
			// UDP already won; the connect is abandoned on cancellation instead,
			// and a connection that completes later is closed.
			let connected = ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
				.connectTimeout(.nanoseconds(.max))
				.connect(to: remote)
			let connection = try await withTaskCancellationHandler {
				try await connected.getAbandoningOnCancel()
			} onCancel: {
				connected.whenSuccess { $0.close(promise: nil) }
			}
			channel = try await connection.eventLoop.submit {
				try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: connection)
			}.get()
		} catch {
			throw .stream(Task.isCancelled ? .cancelled : .io)
		}
		// executeThenClose throws untyped errors; the body's typed error is
		// carried out as a result instead.
		let result: Result<R, DNSExchangeError<HostDNSError>>
		do {
			result = try await channel.executeThenClose { inbound, outbound in
				let stream = HostDNSStream(inbound: inbound, outbound: outbound)
				do throws(DNSExchangeError<HostDNSError>) {
					return try await .success(body(stream))
				} catch {
					return .failure(error)
				}
			}
		} catch {
			throw .stream(Task.isCancelled ? .cancelled : .io)
		}
		return try result.get()
	}

	/// The host resolver's address for `name`, through NIO's blocking
	/// `getaddrinfo` path on a scoped worker thread: one address of whichever
	/// family the host lists first, or nil when the name has none or the
	/// lookup failed. NIO exposes no lookup returning every address or
	/// selecting a family.
	///
	/// `getaddrinfo` cannot be interrupted and may block for many seconds, so
	/// cancellation leaves it to finish alone; its worker then shuts down.
	/// While ``abandonableLookups`` others run, a further call waits for its own
	/// lookup even when cancelled, so repeated cancellation cannot pile up threads.
	package static func firstAddress(of name: String) async -> SocketAddress? {
		await firstAddress(of: name) { try SocketAddress.makeAddressResolvingHost($0, port: 0) }
	}

	static let abandonableLookups = 64
	private static let runningLookups = Atomic(0)

	/// Tests replace the blocking `lookUp`.
	static func firstAddress(
		of name: String,
		lookUp: @escaping @Sendable (String) throws -> SocketAddress
	) async -> SocketAddress? {
		// Darwin's getaddrinfo resolves an empty name to loopback; Linux and Go reject it.
		guard !Task.isCancelled, !name.isEmpty else { return nil }
		let pool = NIOThreadPool(numberOfThreads: 1)
		pool.start()
		let mayAbandon = runningLookups.add(1, ordering: .relaxed).oldValue < abandonableLookups
		let lookup = pool.runIfActive(eventLoop: MultiThreadedEventLoopGroup.singleton.any()) { try lookUp(name) }
		lookup.whenComplete { _ in
			runningLookups.subtract(1, ordering: .relaxed)
			// The lookup has settled; a shutdown failure leaves nothing to release.
			pool.shutdownGracefully { _ in }
		}
		do {
			let address = try await mayAbandon ? lookup.getAbandoningOnCancel() : lookup.get()
			return Task.isCancelled ? nil : address
		} catch {
			// A failed lookup is reported as no address, as Go reports it not found.
			return nil
		}
	}
}

/// A host TCP connection as a DNS byte stream. Reads are sequential, as the
/// TCP and DoH exchanges make them.
package actor HostDNSStream: DNSByteStream {
	private var iterator: NIOAsyncChannelInboundStream<ByteBuffer>.AsyncIterator
	private let outbound: NIOAsyncChannelOutboundWriter<ByteBuffer>

	init(
		inbound: NIOAsyncChannelInboundStream<ByteBuffer>,
		outbound: NIOAsyncChannelOutboundWriter<ByteBuffer>
	) {
		iterator = inbound.makeAsyncIterator()
		self.outbound = outbound
	}

	package func write(_ bytes: [UInt8]) async throws(HostDNSError) {
		do {
			try await outbound.write(ByteBuffer(bytes: bytes))
		} catch {
			throw Task.isCancelled ? .cancelled : .io
		}
	}

	package func read() async throws(HostDNSError) -> [UInt8]? {
		// An actor's stored property cannot be passed inout across a
		// suspension, so the iterator is moved out and back.
		var current = iterator
		defer { iterator = current }
		do {
			guard let buffer = try await current.next(isolation: self) else { return nil }
			return Array(buffer.readableBytesView)
		} catch {
			throw Task.isCancelled ? .cancelled : .io
		}
	}
}
