// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior coverage for Go Tailcat e00cdde exit-node forwarding (tailcat.go
// OnTCP, OnTCPForward, OnUDPForward, Client.DialTCP/DialUDP and nat64Prefix;
// cmd/tailcat TestServeExitNode, TestServeExitNodeUDP) over an in-process relay.

import TailcatTestSupport
import Tailscale
import Testing

@testable import Tailcat

@Suite("tailcat exit node", .timeLimit(.minutes(1)))
struct ExitNodeTests {
	@Test(
		"TCP to any destination is forwarded with the destination the client addressed",
		arguments: ["10.1.2.3", "2001:db8::7"]
	)
	func tcpForwarding(host: String) async throws {
		let pair = try RelayPair()
		let destination = try SocketEndpoint(address: IPAddress(host), port: 443)
		let result = try await pair.run { pair in
			try await pair.server.withTCPForwarding { forwarder in
				try await withThrowingTaskGroup(of: String?.self) { group in
					group.addTask {
						try await forwarder.withConnection { stream in
							let request = try await readAll(stream)
							try await stream.writeAll(Array("to \(stream.localEndpoint): ".utf8) + request)
							try await stream.finishSending()
							return stream.remoteEndpoint.address == pair.client.localAddress ? "" : "wrong client"
						}
					}
					group.addTask {
						try await pair.client.withTCPConnection(to: destination) { stream in
							#expect(stream.remoteEndpoint == destination)
							try await stream.writeAll(Array("hello".utf8))
							try await stream.finishSending()
							return try await String(decoding: readAll(stream), as: UTF8.self)
						}
					}
					var outputs: [String] = []
					for try await output in group { if let output { outputs.append(output) } }
					return outputs.sorted()
				}
			}
		}
		#expect(result == ["", "to \(destination): hello"])
	}

	@Test("Without a forwarding scope, connections to other destinations are dropped")
	func notForwarding() async throws {
		let pair = try RelayPair()
		let outcome = try await pair.run { pair in
			try await withTimeLimitResult(.seconds(3)) {
				try await pair.client.withTCPConnection(
					to: SocketEndpoint(address: IPAddress("10.1.2.3"), port: 443)
				) {
					_ in true
				}
			}
		}
		#expect(outcome == nil)
	}

	@Test("UDP flows carry datagrams both ways, one flow per client endpoint")
	func udpForwarding() async throws {
		let pair = try RelayPair()
		let destination = try SocketEndpoint(address: IPAddress("8.8.8.8"), port: 53)
		// Closing a UDP scope discards datagrams not yet sent, so each side stays
		// open until the other has what it sent.
		let (answered, answer) = AsyncStream<Void>.makeStream()
		let replies = try await pair.run { pair in
			try await pair.server.withUDPForwarding { forwarder in
				try await withThrowingTaskGroup(of: String?.self) { group in
					group.addTask {
						let answers = AsyncCounter(answered)
						for _ in 0..<2 {
							try await forwarder.withFlow { flow in
								#expect(flow.localEndpoint == destination)
								let query = try await flow.receive()
								#expect(query.remote == flow.remoteEndpoint)
								try await flow.send(Array("answer to ".utf8) + query.payload)
								await answers.next()
							}
						}
						return nil
					}
					for index in 0..<2 {
						group.addTask {
							try await pair.client.withUDPConnection(to: destination) { connection in
								#expect(connection.remoteEndpoint == destination)
								try await connection.send(Array("query \(index)".utf8))
								let reply = try await connection.receive()
								#expect(reply.remote == destination)
								answer.yield()
								return String(decoding: reply.payload, as: UTF8.self)
							}
						}
					}
					var replies: [String] = []
					for try await reply in group { if let reply { replies.append(reply) } }
					return replies.sorted()
				}
			}
		}
		#expect(replies == ["answer to query 0", "answer to query 1"])
	}

	@Test("An all-ports listener takes unlistened ports; a port's own listener keeps it")
	func allPorts() async throws {
		let pair = try RelayPair()
		let ports = try await pair.run { pair in
			try await pair.server.withTCPListener(port: 80) { listener in
				let acceptor = listener.acceptor
				return try await pair.server.withTCPListenerOnAllPorts { catchAll in
					let any = catchAll.acceptor
					return try await withThrowingTaskGroup(of: String.self) { group in
						group.addTask {
							try await acceptor.withConnection { stream in
								try await stream.finishSending()
								return "listener \(stream.localEndpoint.port)"
							}
						}
						group.addTask {
							try await any.withConnection { stream in
								try await stream.finishSending()
								return "all ports \(stream.localEndpoint.port)"
							}
						}
						for port: UInt16 in [80, 8443] {
							group.addTask {
								try await pair.client.withTCPConnection(port: port) { stream in
									_ = try await readAll(stream)
									return ""
								}
							}
						}
						var results: [String] = []
						for try await result in group where !result.isEmpty { results.append(result) }
						return results.sorted()
					}
				}
			}
		}
		#expect(ports == ["all ports 8443", "listener 80"])
	}
}

/// The value of `operation`, or nil if it has not finished within `limit`.
func withTimeLimitResult<R: Sendable>(
	_ limit: Duration,
	_ operation: @Sendable @escaping () async throws -> R
) async throws -> R? {
	try await withThrowingTaskGroup(of: R?.self) { group in
		group.addTask { try await operation() }
		group.addTask {
			try await Task.sleep(for: limit)
			return nil
		}
		let first = try await group.next() ?? nil
		group.cancelAll()
		return first
	}
}

/// One shared consumer of a signal stream, usable from successive closures.
actor AsyncCounter {
	private var iterator: AsyncStream<Void>.AsyncIterator

	init(_ stream: AsyncStream<Void>) {
		iterator = stream.makeAsyncIterator()
	}

	func next() async {
		// The iterator shares the stream's storage, so this copy is the consumer.
		var current = iterator
		_ = await current.next(isolation: self)
		iterator = current
	}
}
