// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tailscale
import Testing

@Suite("Scoped TCP receive capability", .timeLimit(.minutes(1)))
struct NodeReceiveCapabilityTests {
	@Test("Joined receiver preserves buffered bytes and EOF, then expires with the owner")
	func scope() async throws(any Error) {
		try await TailscaleNode.withLocalTestRuntime { node in
			let endpoint = try await SocketEndpoint(address: node.ipv4Address(), port: 8100)
			try await node.withTCPListener(at: endpoint) { listener in
				let acceptor = listener.acceptor
				async let server = acceptor.withConnection { stream throws(any Error) in
					let receiver = stream.receiver
					async let bytes = receiver.receive(maximumLength: 1)
					try await stream.writeAll([9])
					let first = try await bytes
					#expect(first == [1])
					#expect(try await receiver.receive() == [2, 3])
					#expect(try await receiver.receive() == nil)
					try await stream.finishSending()
					return receiver
				}
				try await node.withTCPConnection(to: endpoint) { stream throws(NodeError) in
					try await stream.writeAll([1, 2, 3])
					try await stream.finishSending()
					#expect(try await stream.receive() == [9])
					#expect(try await stream.receive() == nil)
				}
				let receiver = try await server
				await #expect(throws: NodeError.invalidSocket) { try await receiver.receive() }
			}
		}
	}

	@Test("Cancellation interrupts a pending capability receive and leaves its owner usable")
	func cancellation() async throws(any Error) {
		try await TailscaleNode.withLocalTestRuntime { node in
			let endpoint = try await SocketEndpoint(address: node.ipv4Address(), port: 8101)
			try await node.withTCPListener(at: endpoint) { listener in
				let acceptor = listener.acceptor
				async let server: Void = acceptor.withConnection { stream in
					let receiver = stream.receiver
					await withTaskGroup(of: Void.self) { group in
						group.addTask {
							await #expect(throws: NodeError.cancelled) { try await receiver.receive() }
						}
						group.cancelAll()
					}
					try await stream.writeAll([7])
					#expect(try await receiver.receive() == [8])
					try await stream.finishSending()
				}
				try await node.withTCPConnection(to: endpoint) { stream throws(NodeError) in
					#expect(try await stream.receive() == [7])
					try await stream.writeAll([8])
					try await stream.finishSending()
					#expect(try await stream.receive() == nil)
				}
				try await server
			}
		}
	}
}
