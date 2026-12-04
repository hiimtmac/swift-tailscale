// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tailscale
import Testing

@Suite("Public receive arrays retain independent ownership", .timeLimit(.minutes(1)))
struct NodeReceiveOwnershipTests {
	// 1472 payload bytes plus IPv4/UDP headers reach the 1500-byte dispatch limit.
	@Test("UDP arrays survive further receives and copy-on-write mutation", arguments: [0, 1, 33, 1472])
	func udp(length: Int) async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 1237)
			try await node.withUDPSocket(at: local) { socket throws(NodeError) in
				let expected = (0..<length).map { UInt8(truncatingIfNeeded: $0) }
				try await socket.send(expected, to: local)
				let first = try await socket.receive()
				try await socket.send([42, 43, 44], to: local)
				let second = try await socket.receive()
				#expect(first.payload == expected)
				#expect(second.payload == [42, 43, 44])
				var changed = first.payload
				changed.append(99)
				#expect(first.payload == expected)
				#expect(changed == expected + [99])
			}
		}
	}

	@Test("TCP arrays survive ring reuse and sharing with a child task")
	func tcp() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 8001)
			try await node.withTCPListener(at: local) { listener in
				let acceptor = listener.acceptor
				async let server: Void = acceptor.withConnection { stream throws(NodeError) in
					for _ in 0..<2 {
						guard let request = try await stream.receive() else {
							Issue.record("Unexpected EOF")
							return
						}
						try await stream.writeAll(request)
					}
				}
				try await node.withTCPConnection(to: local) { stream in
					try await stream.writeAll([1, 2, 3])
					let first = try await stream.receive()
					async let checksum = first?.reduce(0) { $0 + Int($1) }
					try await stream.writeAll([4, 5, 6])
					let second = try await stream.receive()
					#expect(first == [1, 2, 3])
					#expect(second == [4, 5, 6])
					#expect(await checksum == 6)
				}
				try await server
			}
		}
	}
}
