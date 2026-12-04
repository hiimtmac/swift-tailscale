// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Tailscale
import Testing

@_spi(AdapterSupport) @testable import TailscaleProxy
@Suite("Managed proxy TCP forwarding", .timeLimit(.minutes(1)))
struct ProxyTransferTests {
	// Port of Go v1.104.2 net/socks5.TestTCPHalfClose. Mandatory authentication
	// and the shared CONNECT frontend extend the same byte/EOF expectations.
	@Test("tailscale.com/net/socks5::TestTCPHalfClose", arguments: ProxyProtocol.allCases, [false, true])
	func halfClose(
		protocolKind: ProxyProtocol,
		ipv6: Bool
	) async throws(any Error) {
		try await ProxyFixture.withProxy(protocol: protocolKind, ipv6: ipv6) { node, proxy, address, loops in
			let destination = try await SocketEndpoint(
				address: ipv6 ? node.ipv6Address() : node.ipv4Address(),
				port: 9011
			)
			try await node.withTCPListener(at: destination) { listener in
				let acceptor = listener.acceptor
				async let server: Void = acceptor.withConnection { stream in
					var request: [UInt8] = []
					while let bytes = try await stream.receive() { request.append(contentsOf: bytes) }
					#expect(String(decoding: request, as: UTF8.self) == "we are so winning")
					try await stream.writeAll(request)
					try await stream.finishSending()
				}
				let client = try await ProxyFixture.connect(to: address, on: loops)
				try await client.executeThenClose { input, output in
					var request = ProxyFixture.request(
						protocol: protocolKind,
						credentials: proxy.credentials,
						host: destination.address.description,
						port: destination.port
					)
					request.writeString("we are so winning")
					try await output.write(request)
					try await client.channel.writeAndFlush(ByteBuffer()).get()
					try await client.channel.close(mode: .output).get()
					var response = ByteBuffer()
					for try await chunk in input { response.writeImmutableBuffer(chunk) }
					let text = String(decoding: response.readableBytesView, as: UTF8.self)
					#expect(text.hasSuffix("we are so winning"))
					if protocolKind == .httpConnect {
						#expect(text.hasPrefix("HTTP/1.1 200 Connection Established\r\n\r\n"))
					} else {
						#expect(response.getBytes(at: 0, length: 7) == [5, 2, 1, 0, 5, 0, 0])
						#expect(response.readableBytes == 4 + (ipv6 ? 22 : 10) + 17)
					}
				}
				try await server
			}
		}
	}

	@Test("Shutdown joins partial handshakes without stopping the node", arguments: ProxyProtocol.allCases)
	func shutdown(protocolKind: ProxyProtocol) async throws(any Error) {
		try await ProxyFixture.withProxy(protocol: protocolKind) { node, proxy, address, loops in
			let client = try await ProxyFixture.connect(to: address, on: loops)
			try await client.executeThenClose { input, output in
				try await output.write(ByteBuffer(bytes: [protocolKind == .socks5 ? 5 : 67]))
				await proxy.shutdown()
				var iterator = input.makeAsyncIterator()
				do {
					#expect(try await iterator.next() == nil)
				} catch let error as IOError {
					// Abortive shutdown may close before the OS socket's partial
					// handshake is read, producing RST instead of FIN. Both mean
					// the owned connection is closed; orderly half-close is tested
					// separately and must still preserve all response bytes.
					#if os(Linux)
						#expect(error.errnoCode == 104)
					#else
						#expect(error.errnoCode == 54)
					#endif
				}
			}
			_ = try await node.ipv4Address()
		}
	}

	@Test("Unknown names return failure with no host-network fallback", arguments: ProxyProtocol.allCases)
	func resolution(protocolKind: ProxyProtocol) async throws(any Error) {
		try await ProxyFixture.withProxy(protocol: protocolKind) { _, proxy, address, loops in
			let client = try await ProxyFixture.connect(to: address, on: loops)
			try await client.executeThenClose { input, output in
				try await output.write(
					ProxyFixture.request(
						protocol: protocolKind,
						credentials: proxy.credentials,
						host: "does-not-exist.invalid",
						port: 443
					)
				)
				var bytes = ByteBuffer()
				for try await chunk in input { bytes.writeImmutableBuffer(chunk) }
				if protocolKind == .socks5 {
					#expect(bytes.getBytes(at: 4, length: 2) == [5, 1])
				} else {
					#expect(String(decoding: bytes.readableBytesView, as: UTF8.self).hasPrefix("HTTP/1.1 502"))
				}
			}
		}
	}
	@Test("A paced reader receives a response larger than all forwarding buffers", arguments: ProxyProtocol.allCases)
	func pacedReader(protocolKind: ProxyProtocol) async throws(any Error) {
		try await ProxyFixture.withProxy(protocol: protocolKind) { node, proxy, address, loops in
			let endpoint = try await SocketEndpoint(address: node.ipv4Address(), port: 9013)
			try await node.withTCPListener(at: endpoint) { listener in
				let acceptor = listener.acceptor
				async let server: Void = acceptor.withConnection { stream in
					while let _ = try await stream.receive() {}
					for block in 0..<256 {
						try await stream.writeAll(Array(repeating: UInt8(block), count: 16_384))
					}
					try await stream.finishSending()
				}
				let client = try await ProxyFixture.connect(to: address, on: loops)
				try await client.executeThenClose { input, output in
					try await output.write(
						ProxyFixture.request(
							protocol: protocolKind,
							credentials: proxy.credentials,
							host: endpoint.address.description,
							port: endpoint.port
						)
					)
					try await client.channel.writeAndFlush(ByteBuffer()).get()
					try await client.channel.close(mode: .output).get()
					let headerCount =
						protocolKind == .socks5 ? 14 : "HTTP/1.1 200 Connection Established\r\n\r\n".utf8.count
					var count = -headerCount
					for try await buffer in input {
						var valid = true
						for byte in buffer.readableBytesView {
							if count >= 0 { valid = valid && byte == UInt8(truncatingIfNeeded: count / 16_384) }
							count += 1
							if count.isMultiple(of: 512) { await Task.yield() }
						}
						#expect(valid)
					}
					#expect(count == 4_194_304)
				}
				try await server
			}
		}
	}
}
