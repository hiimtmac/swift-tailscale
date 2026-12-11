// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("TCP scoped capabilities and storage", .timeLimit(.minutes(1)))
struct TCPOwnershipTests {
	@Test("A zero-length receive waits without consuming buffered data")
	func zeroReceive() throws {
		var socket = TCPConnection.tcpEstablished()
		socket.tcpFeed(payload: [1, 2, 3])
		let blocked: Bool
		switch try socket.receive(maximumLength: 0) {
		case .waiting: blocked = true
		default: blocked = false
		}
		#expect(blocked)
		let data = try (socket.receive(maximumLength: nil)).tcpReadBytes()
		#expect(data == [1, 2, 3])
	}

	@Test("Released terminal sockets free byte storage and reject stale senders")
	func storageRelease() throws {
		var stack = StackInterface(configuration: .init())
		try stack.setAddresses([tcpLocal.address])
		let handle = try stack.connectTCP(from: tcpLocal, to: tcpRemote)
		stack.tcpSockets[handle.index].connection.remote = nil
		stack.tcpSockets[handle.index].connection.state = .closed
		stack.releaseTCP(handle)
		_ = stack.pollTCP(now: .zero)
		let bytes =
			stack.tcpSockets[handle.index].connection.transmitted.capacity
			+ stack.tcpSockets[handle.index].connection.received.buffer.capacity
		#expect(bytes == 0)
		let replacement = try stack.connectTCP(from: tcpLocal, to: tcpRemote)
		#expect(replacement.index == handle.index)
		#expect(replacement.generation != handle.generation)
		#expect(throws: NetstackError.invalidSocket) { _ = try stack.sendTCP(handle, bytes: [1].span) }
	}

	@Test("Concurrent accept capabilities remain scoped and stale listeners fail")
	func concurrentAccept() async {
		let stack = UserspaceStack()
		await withTaskGroup(of: Void.self) { runner in
			runner.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			do throws(NetstackError) {
				let stale = try await stack.withTCPListener(at: tcpLocal) { listener in listener.acceptor }
				try await stack.withTCPListener(at: tcpLocal) { listener throws(NetstackError) in
					do throws(NetstackError) {
						try await stale.withConnection { _ in
							Issue.record("Stale listener accepted")
							return ()
						}
					} catch {
						#expect(error == .invalidSocket)
					}
					let acceptor = listener.acceptor
					await withTaskGroup(of: NetstackError?.self) { group in
						for _ in 0..<2 {
							group.addTask {
								do throws(NetstackError) {
									try await acceptor.withConnection { _ in
										Issue.record("Unexpected connection")
										return ()
									}
									return nil
								} catch {
									return error
								}
							}
						}
						for _ in 0..<10000 {
							if await stack.socketWaiterCount == 2 { break }
							await Task.yield()
						}
						#expect(await stack.socketWaiterCount == 2)
						group.cancelAll()
						for await result in group { #expect(result == .cancelled) }
					}
				}
			} catch {
				Issue.record(error)
			}
			runner.cancelAll()
		}
		#expect(await stack.socketWaiterCount == 0)
	}
}
