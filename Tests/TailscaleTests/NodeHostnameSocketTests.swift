// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import Tailscale
import Testing

@Suite("Embedded MagicDNS socket consumers", .timeLimit(.minutes(1)))
struct NodeHostnameSocketTests {
	@Test("TCP resolves search names and FQDNs for both address families", arguments: [false, true])
	func tcp(ipv6: Bool) async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = if ipv6 { try await node.ipv6Address() } else { try await node.ipv4Address() }
			try await node.withTCPListener(at: .init(address: address, port: 8443)) { listener in
				let acceptor = listener.acceptor
				async let server: Void = acceptor.withConnection { stream throws(NodeError) in
					#expect(try await stream.receive() == [1, 2, 3])
					try await stream.writeAll([4, 5, 6])
					try await stream.finishSending()
				}
				try await node.withTCPConnection(
					to: ipv6 ? "PEER1.example.ts.net." : "peer1",
					port: 8443,
					family: ipv6 ? .ipv6 : .ipv4
				) { stream throws(NodeError) in
					#expect(stream.remoteEndpoint.address == address)
					try await stream.writeAll([1, 2, 3])
					#expect(try await stream.receive() == [4, 5, 6])
					#expect(try await stream.receive() == nil)
					try await stream.finishSending()
				}
				try await server
			}
		}
	}

	@Test("The dial race takes IPv4 at once when IPv6 refuses, and IPv6 when both listen")
	func racing() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let v4 = try await node.ipv4Address()
			let v6 = try await node.ipv6Address()
			let remotes = [SocketEndpoint(address: v6, port: 8444), SocketEndpoint(address: v4, port: 8444)]
			// Only IPv4 listens: the refused IPv6 attempt starts IPv4 without waiting.
			try await node.withTCPListener(at: .init(address: v4, port: 8444)) { listener in
				let acceptor = listener.acceptor
				async let server: Void = acceptor.withConnection { stream throws(NodeError) in
					try await stream.finishSending()
				}
				// A delay far beyond any scheduling latency: finishing well before it
				// shows the refusal started IPv4, not the timer.
				let start = ContinuousClock.now
				let stream = try await node.raceTCPStreams(remotes, delay: .seconds(30))
				#expect(stream.remoteEndpoint.address == v4)
				#expect(ContinuousClock.now - start < .seconds(15))
				try await stream.close()
				try await server
			}
			try await node.withTCPListener(at: .init(address: v4, port: 8444)) { _ in
				try await node.withTCPListener(at: .init(address: v6, port: 8444)) { six in
					let acceptor = six.acceptor
					async let server: Void = acceptor.withConnection { stream throws(NodeError) in
						try await stream.finishSending()
					}
					let stream = try await node.raceTCPStreams(remotes, delay: .seconds(30))
					#expect(stream.remoteEndpoint.address == v6)
					try await stream.close()
					try await server
				}
			}
		}
	}

	@Test("UDP uses the same resolver with a socket-compatible family", arguments: [false, true])
	func udp(ipv6: Bool) async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let answer = try await node.resolve("PeEr1", family: ipv6 ? .ipv6 : .ipv4)
			let endpoint = answer.endpoint(port: 5353)
			try await node.withUDPSocket(at: endpoint) { socket throws(NodeError) in
				try await socket.send([1, 2, 3], to: endpoint)
				let datagram = try await socket.receive()
				#expect(datagram.payload == [1, 2, 3])
				#expect(datagram.remote == endpoint)
			}
		}
	}

	@Test("A negative TCP lookup preserves the operation error and does not enter the body")
	func negativeTCP() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			do throws(SocketScopeError<Never>) {
				try await node.withTCPConnection(to: "unknown", port: 443) { _ in
					Issue.record("An unresolved destination entered its socket scope")
				}
				Issue.record("An unresolved destination connected")
			} catch {
				#expect(error == .operation(.nameNotFound))
			}
		}
	}

	@Test("Cancellation interrupts hostname connection setup before the initial map")
	func cancelledTCP() async throws {
		let node = try TailscaleNode()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(SocketScopeError<Never>) {
					try await node.withTCPConnection(to: "peer1", port: 443) { _ in
						Issue.record("Cancelled setup entered its socket scope")
					}
					Issue.record("Cancelled setup connected")
				} catch {
					#expect(error == .operation(.cancelled))
				}
			}
			// Other lifecycle tests observe the exact waiter count using testable
			// access; this public-only consumer also checks cancellation on entry.
			group.cancelAll()
		}
		await node.shutdown()
	}
}
