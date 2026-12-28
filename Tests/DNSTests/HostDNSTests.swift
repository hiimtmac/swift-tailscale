// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// DNS over the host's sockets, against servers on host loopback: the path Go's
// forwarder takes (SystemDial) to a resolver no tailnet route covers.
import Control
import Dispatch
import DNS
import NIOCore
import NIOPosix
import Testing

@testable import DNSNative

@Suite("DNS over host sockets", .timeLimit(.minutes(1)))
struct HostDNSTests {
	@Test("UDP skips a datagram with another ID and returns the reply that answers the query")
	func udp() async throws {
		let query = try DNSQuery(id: 0x4242, name: "host.example", type: .a)
		let channel = try await DatagramBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel<AddressedEnvelope<ByteBuffer>, AddressedEnvelope<ByteBuffer>>(
						wrappingChannelSynchronously: channel
					)
				}
			}
		let server = try #require(channel.channel.localAddress)
		try await channel.executeThenClose { inbound, outbound in
			async let response = HostDNS.udp(query, to: server)
			var iterator = inbound.makeAsyncIterator()
			let request = try #require(try await iterator.next())
			#expect(Array(request.data.readableBytesView) == query.bytes)
			let answer = NameLookupTests.answer("host.example", type: 1, rdata: [192, 0, 2, 9])
			var stray = NameLookupTests.reply(to: query, answers: [answer])
			stray[1] ^= 0xFF
			for bytes in [stray, NameLookupTests.reply(to: query, answers: [answer])] {
				try await outbound.write(
					AddressedEnvelope(remoteAddress: request.remoteAddress, data: ByteBuffer(bytes: bytes))
				)
			}
			let reply = try await response
			#expect(reply.id == 0x4242)
			#expect(try reply.addresses(for: query).addresses == [IPAddressText("192.0.2.9").address])
		}
	}

	@Test("TCP carries a length-prefixed query and reply")
	func tcp() async throws {
		let query = try DNSQuery(id: 7, name: "big.example", type: .a)
		let answer = NameLookupTests.answer("big.example", type: 1, rdata: [192, 0, 2, 10])
		let reply = NameLookupTests.reply(to: query, answers: [answer])
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { child in
				child.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: child)
				}
			}
		let server = try #require(listener.channel.localAddress)
		try await listener.executeThenClose { connections in
			async let response = HostDNS.withConnection(to: server) {
				stream throws(DNSExchangeError<HostDNSError>) in
				try await DNSOverTCP.exchange(query, over: stream)
			}
			var accepted = connections.makeAsyncIterator()
			let connection = try #require(try await accepted.next())
			try await connection.executeThenClose { inbound, outbound in
				var received: [UInt8] = []
				for try await buffer in inbound {
					received += buffer.readableBytesView
					if received.count >= query.bytes.count + 2 { break }
				}
				#expect(received == [0, UInt8(query.bytes.count)] + query.bytes)
				try await outbound.write(ByteBuffer(bytes: [0, UInt8(reply.count)] + reply))
			}
			let result = try await response
			#expect(try result.addresses(for: query).addresses == [IPAddressText("192.0.2.10").address])
		}
	}

	@Test("A refused TCP connection is a stream failure")
	func refused() async throws {
		// Bind and close a listener so its port is very likely unused.
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0).get()
		let address = try #require(listener.localAddress)
		try await listener.close()
		await #expect(throws: DNSExchangeError<HostDNSError>.self) {
			try await HostDNS.withConnection(to: address) { _ in () }
		}
	}

	@Test("Cancellation abandons a connect that has no answer")
	func cancelledConnect() async throws {
		// TEST-NET-1 is never assigned: the SYN is dropped or has no route,
		// and either way the connect must end with the caller's task. Port 9,
		// because some networks answer port 53 for every address.
		let remote = try SocketAddress(ipAddress: "192.0.2.1", port: 9)
		let clock = ContinuousClock()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: DNSExchangeError<HostDNSError>.self) {
					try await HostDNS.withConnection(to: remote) { _ in () }
				}
			}
			try? await clock.sleep(for: .milliseconds(100))
			let cancelled = clock.now
			group.cancelAll()
			await group.waitForAll()
			// Far beyond any scheduling latency, and well before the system gives
			// up on an unanswered SYN after more than a minute.
			#expect(clock.now - cancelled < .seconds(30))
		}
	}

	@Test("Cancellation leaves a blocked host lookup behind")
	func cancelledLookup() async throws {
		let (started, starts) = AsyncStream<Void>.makeStream()
		let release = DispatchSemaphore(value: 0)
		// Also when the test fails, so its worker thread ends.
		defer { release.signal() }
		await withTaskGroup(of: SocketAddress?.self) { group in
			group.addTask {
				await HostDNS.firstAddress(of: "stuck.example") { _ in
					starts.yield()
					// Longer than the suite's time limit if the caller had to wait for it.
					_ = release.wait(timeout: .now() + 90)
					throw HostDNSError.io
				}
			}
			for await _ in started { break }
			group.cancelAll()
			#expect(await group.next() == .some(nil))
		}
	}

	@Test("The host resolver gives one address; an empty name has none")
	func hostResolver() async throws {
		let address = try #require(await HostDNS.firstAddress(of: "localhost"))
		#expect(address.ipAddress == "127.0.0.1" || address.ipAddress == "::1")
		#expect(await HostDNS.firstAddress(of: "") == nil)
	}
}
