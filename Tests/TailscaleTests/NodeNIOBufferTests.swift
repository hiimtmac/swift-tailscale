// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Tailscale
import Testing

@Suite("Package NIO buffer capabilities", .timeLimit(.minutes(1)))
struct NodeNIOBufferTests {
	@Test("Owned buffers preserve partial I/O, COW and stale-handle rejection", arguments: [false, true])
	func roundTrip(ipv6: Bool) async throws(any Error) {
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = if ipv6 { try await node.ipv6Address() } else { try await node.ipv4Address() }
			let endpoint = SocketEndpoint(address: address, port: 8102)
			try await node.withTCPListener(at: endpoint) { listener in
				let acceptor = listener.acceptor
				async let server = acceptor.withConnection { stream throws(any Error) in
					let receiver = stream.receiver
					while let buffer = try await receiver.receiveByteBuffer(maximumLength: 997) {
						var changed = buffer
						changed.setInteger(UInt8(9), at: changed.readerIndex)
						#expect(buffer.readableBytesView.allSatisfy { $0 == 42 })
						try await stream.sender.writeAll(buffer)
					}
					try await stream.finishSending()
					return (stream.sender, receiver)
				}
				try await node.withTCPConnection(to: endpoint) { stream throws(any Error) in
					let sender = stream.sender
					async let sending: Void = {
						try await sender.writeAll(Array(repeating: 42, count: 65_536))
						try await sender.finishSending()
					}()
					var count = 0
					while let buffer = try await stream.receiver.receiveByteBuffer(maximumLength: 503) {
						#expect(buffer.readableBytesView.allSatisfy { $0 == 42 })
						count += buffer.readableBytes
					}
					try await sending
					#expect(count == 65_536)
				}
				let (sender, receiver) = try await server
				await #expect(throws: NodeError.invalidSocket) {
					try await receiver.receiveByteBuffer(maximumLength: 1)
				}
				await #expect(throws: NodeError.invalidSocket) { try await sender.writeAll(ByteBuffer(bytes: [1])) }
				try await sender.writeAll(ByteBuffer())
			}
		}
	}
}
