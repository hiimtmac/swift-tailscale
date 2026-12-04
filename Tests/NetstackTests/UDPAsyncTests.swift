// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("Userspace UDP structured lifecycle", .timeLimit(.minutes(1)))
struct UDPAsyncTests {
	@Test(
		"Async whole/empty datagrams and truncated receives through the packet endpoint",
		arguments: [false, true]
	)
	func loopback(ipv6: Bool) async {
		let stack = UserspaceStack()
		let address: IPAddress =
			ipv6 ? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) : .v4([100, 64, 0, 1])
		let endpoint = UDPEndpoint(address: address, port: 1000)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {
					#expect(error == .cancelled || error == .closed)
				}
			}
			group.addTask {
				do throws(NetstackError) {
					while let packets = try await stack.receive() { try await stack.send(packets) }
				} catch {
					#expect(error == .cancelled || error == .closed)
				}
			}
			do throws(NetstackError) {
				try await stack.setAddresses([address])
				try await stack.withUDPSocket(at: endpoint) { socket throws(NetstackError) in
					#expect(socket.localEndpoint == endpoint)
					for bytes in [Array("hello".utf8), []] {
						try await socket.send(Packet(bytes.span), to: endpoint)
						let received = try await socket.receive()
						#expect(received.payload.udpBytes() == bytes)
						#expect(received.remote == endpoint)
						#expect(received.truncatedLength == nil)
					}
					try await socket.send(Packet(Array("abcdef".utf8).span), to: endpoint)
					let received = try await socket.receive(maximumLength: 4)
					#expect(received.payload.udpBytes() == Array("abcd".utf8))
					#expect(received.truncatedLength == 6)
					// async let children are joined before the borrowed socket scope exits.
					let sender = socket.sender
					async let sending: Void = sender.send(Packet([42].span), to: endpoint)
					let concurrent = try await socket.receive()
					do { try await sending } catch {
						Issue.record(error)
					}
					#expect(concurrent.payload.udpBytes() == [42])
					do throws(NetstackError) {
						_ = try await socket.receive(maximumLength: 0)
						Issue.record("Zero receive buffer")
					} catch {
						#expect(error == .zeroBuffer)
					}
				}
				#expect(await stack.openUDPSocketCount == 0)
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
		}
		#expect(await stack.socketWaiterCount == 0)
	}

	@Test(
		"Cancellation wakes receive and capacity-blocked send; scope releases storage",
		arguments: [false, true]
	)
	func cancellation(send: Bool) async {
		var config = NetstackConfiguration()
		config.udpMessageCount = 0
		let stack = UserspaceStack(configuration: config)
		let endpoint = UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1000)
		await withTaskGroup(of: Void.self) { runner in
			runner.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			await withTaskGroup(of: NetstackError?.self) { group in
				group.addTask {
					do throws(NetstackError) {
						try await stack.withUDPSocket(at: endpoint) { socket throws(NetstackError) in
							if send {
								try await socket.send(Packet(Span()), to: endpoint)
							} else {
								_ = try await socket.receive()
							}
						}
						return nil
					} catch {
						return error
					}
				}
				for _ in 0..<10_000 {
					let open = await stack.openUDPSocketCount
					let waiting = await stack.socketWaiterCount
					if open == 1, waiting == 1 { break }
					await Task.yield()
				}
				#expect(await stack.openUDPSocketCount == 1)
				#expect(await stack.socketWaiterCount == 1)
				group.cancelAll()
				#expect(await group.next() == .some(.cancelled))
			}
			#expect(await stack.openUDPSocketCount == 0)
			#expect(await stack.socketWaiterCount == 0)
			runner.cancelAll()
		}
	}

	@Test("Stack closure wakes a pending receive; throwing scopes close their socket")
	func closure() async {
		let stack = UserspaceStack()
		let endpoint = UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1000)
		await withTaskGroup(of: Void.self) { runner in
			runner.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			do throws(NetstackError) {
				try await stack.withUDPSocket(at: endpoint) { _ throws(NetstackError) in
					throw .unaddressable
				}
			} catch {
				#expect(error == .unaddressable)
			}
			#expect(await stack.openUDPSocketCount == 0)
			await withTaskGroup(of: NetstackError?.self) { group in
				group.addTask {
					do throws(NetstackError) {
						try await stack.withUDPSocket(at: endpoint) { socket throws(NetstackError) in
							_ = try await socket.receive()
						}
						return nil
					} catch {
						return error
					}
				}
				for _ in 0..<10_000 {
					if await stack.socketWaiterCount == 1 { break }
					await Task.yield()
				}
				#expect(await stack.socketWaiterCount == 1)
				await stack.close()
				#expect(await group.next() == .some(.closed))
			}
			runner.cancelAll()
		}
		#expect(await stack.openUDPSocketCount == 0)
	}

	@Test("Binding before runner startup suspends and remains cancellable")
	func beforeStart() async {
		let stack = UserspaceStack()
		await withTaskGroup(of: NetstackError?.self) { group in
			group.addTask {
				do throws(NetstackError) {
					try await stack.withUDPSocket(at: .init(address: .v4([127, 0, 0, 1]), port: 1000)) { _ in
						Issue.record("Ran without a driver")
						return ()
					}
					return nil
				} catch {
					return error
				}
			}
			for _ in 0..<10_000 {
				if await stack.socketWaiterCount == 1 { break }
				await Task.yield()
			}
			#expect(await stack.socketWaiterCount == 1)
			group.cancelAll()
			#expect(await group.next() == .some(.cancelled))
		}
		await stack.close()
	}

	@Test("A retained sender cannot use a replacement socket after its owning scope ends")
	func staleSender() async {
		let stack = UserspaceStack()
		let endpoint = UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1000)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			do throws(NetstackError) {
				let sender = try await stack.withUDPSocket(at: endpoint) { socket in socket.sender }
				try await stack.withUDPSocket(at: endpoint) { _ throws(NetstackError) in
					do throws(NetstackError) {
						try await sender.send(Packet([42].span), to: endpoint)
						Issue.record("Stale sender accessed the replacement")
					} catch {
						#expect(error == .invalidSocket)
					}
				}
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
		}
	}

	@Test("Concurrent senders drain through a one-message transmit buffer without losing datagrams")
	func sendBackpressure() async {
		var config = NetstackConfiguration()
		config.udpBufferSize = 2
		config.udpMessageCount = 1
		let stack = UserspaceStack(configuration: config)
		let endpoint = UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1000)
		let (drained, completion) = AsyncStream<Void>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			group.addTask {
				defer { completion.finish() }
				var seen = Set<[UInt8]>()
				do throws(NetstackError) {
					while seen.count < 256, let packets = try await stack.receive() {
						for index in 0..<packets.count {
							let bytes = packets[index].udpBytes()
							#expect(bytes.count == 30)
							#expect(seen.insert(Array(bytes.suffix(2))).inserted)
						}
					}
					#expect(seen.count == 256)
				} catch {
					Issue.record(error)
				}
			}
			do throws(NetstackError) {
				try await stack.withUDPSocket(at: endpoint) { socket in
					let sender = socket.sender
					await withTaskGroup(of: Void.self) { writers in
						for writer in UInt8(0)..<8 {
							writers.addTask {
								do throws(NetstackError) {
									for sequence in UInt8(0)..<32 {
										try await sender.send(Packet([writer, sequence].span), to: endpoint)
									}
								} catch {
									Issue.record(error)
								}
							}
						}
					}
					var iterator = drained.makeAsyncIterator()
					_ = await iterator.next()
				}
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
		}
		#expect(await stack.socketWaiterCount == 0)
	}
}
