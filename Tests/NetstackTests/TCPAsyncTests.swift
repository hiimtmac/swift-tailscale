// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("Userspace TCP structured lifecycle", .timeLimit(.minutes(1)))
struct TCPAsyncTests {
	@Test("Bidirectional byte stream and half-close", arguments: [false, true])
	func duplex(ipv6: Bool) async {
		let stack = UserspaceStack()
		let address: IPAddress =
			ipv6 ? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) : .v4([100, 64, 0, 1])
		let server = TCPEndpoint(address: address, port: 1000)
		let client = TCPEndpoint(address: address, port: 2000)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			group.addTask {
				do throws(NetstackError) {
					while let packets = try await stack.receive() { try await stack.send(packets) }
				} catch {
					let condition1 = error == .cancelled || error == .closed
					#expect(condition1)
				}
			}
			do throws(NetstackError) {
				try await stack.setAddresses([address])
				try await stack.withTCPListener(at: server) { listener throws(NetstackError) in
					await withTaskGroup(of: Void.self) { clients in
						clients.addTask {
							do throws(NetstackError) {
								try await stack.withTCPConnection(from: client, to: server) {
									stream throws(NetstackError) in
									let condition2 = stream.localEndpoint == client
									#expect(condition2)
									let condition3 = stream.remoteEndpoint == server
									#expect(condition3)
									let data = Array("request".utf8)
									let condition4 = try await stream.send(Packet(data.span)) == data.count
									#expect(condition4)
									// An empty send returns at once instead of waiting for ring space.
									let empty = try await stream.send(Packet([UInt8]().span))
									#expect(empty == 0)
									// Exercise half-close after acceptance here; TCPPreacceptEOFTests
									// separately forces the peer's FIN to arrive before acceptance.
									let ready = try await stream.receive()
									if let ready {
										let condition5 = ready.udpBytes() == [1]
										#expect(condition5)
									} else {
										Issue.record("Missing ready")
									}
									try await stream.finishSending()
									let response = try await stream.receive()
									if let response {
										let condition6 = response.udpBytes() == Array("response".utf8)
										#expect(condition6)
									} else {
										Issue.record("Missing half-close response")
									}
									let condition7 = try await tcpIsEOF(stream.receive())
									#expect(condition7)
								}
							} catch {
								Issue.record(error)
							}
						}
						do throws(NetstackError) {
							try await listener.withConnection { stream throws(NetstackError) in
								let condition8 = stream.localEndpoint == server
								#expect(condition8)
								let condition9 = stream.remoteEndpoint == client
								#expect(condition9)
								let request = try await stream.receive(maximumLength: 3)
								if let request {
									let condition10 = request.udpBytes() == Array("req".utf8)
									#expect(condition10)
								} else {
									Issue.record("Missing request")
								}
								let suffix = try await stream.receive()
								if let suffix {
									let condition11 = suffix.udpBytes() == Array("uest".utf8)
									#expect(condition11)
								}
								let condition12 = try await stream.send(Packet([1].span)) == 1
								#expect(condition12)
								let condition13 = try await tcpIsEOF(stream.receive())
								#expect(condition13)
								let condition14 = try await stream.send(Packet(Array("response".utf8).span)) == 8
								#expect(condition14)
							}
						} catch {
							Issue.record(error)
						}
					}
				}
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
		}
		let condition15 = await stack.openTCPSocketCount == 0
		#expect(condition15)
		let condition16 = await stack.socketWaiterCount == 0
		#expect(condition16)
	}

	@Test("A dial succeeds when the peer's data and FIN arrive before it resumes", arguments: [false, true])
	func peerFinishesBeforeDialResumes(scoped: Bool) async {
		let stack = UserspaceStack()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			group.addTask {
				do throws(NetstackError) {
					try await stack.setAddresses([tcpLocal.address])
					if scoped {
						try await stack.withTCPConnection(from: tcpLocal, to: tcpRemote) {
							stream throws(NetstackError) in
							try await Self.exchangeAfterEOF(stream)
						}
					} else {
						let stream = try await stack.openTCPConnection(from: tcpLocal, to: tcpRemote)
						try await Self.exchangeAfterEOF(stream)
						await stream.close()
					}
				} catch {
					Issue.record(error)
				}
			}
			do throws(NetstackError) {
				guard let first = try await stack.receive(), let (syn, _) = Self.segment(first[0]) else {
					throw .closed
				}
				var reply = TCPSegment(source: tcpRemote, destination: tcpLocal)
				reply.flags = 2
				reply.sequence = 100
				reply.acknowledgment = syn.sequence &+ 1
				reply.window = 1024
				var batch = UniqueArray<Packet>()
				batch.append(reply.encode(Span()))
				reply.flags = 1
				reply.sequence = 101
				batch.append(reply.encode(Array("hi".utf8).span))
				// One batch: the stack reaches CLOSE_WAIT before the dial can resume.
				try await stack.send(batch)
				var received: [UInt8] = []
				while received.count < 5 {
					guard let packets = try await stack.receive() else { break }
					for index in 0..<packets.count {
						guard let (segment, payload) = Self.segment(packets[index]) else { continue }
						#expect(!segment.rst)
						received += payload
					}
				}
				#expect(received == Array("reply".utf8))
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
		}
	}

	private static func exchangeAfterEOF(_ stream: borrowing TCPStream) async throws(NetstackError) {
		#expect(try await stream.receive()?.udpBytes() == Array("hi".utf8))
		#expect(try await tcpIsEOF(stream.receive()))
		#expect(try await stream.send(Packet(Array("reply".utf8).span)) == 5)
	}

	private static func segment(_ packet: borrowing Packet) -> (TCPSegment, payload: [UInt8])? {
		guard let header = StackIPHeader(packet.bytes) else { return nil }
		let bytes = packet.bytes.extracting(header.payloadRange)
		guard let segment = TCPSegment(header, bytes: bytes) else { return nil }
		return (segment, (segment.headerLength..<bytes.count).map { bytes[$0] })
	}

	@Test("Source-address loss wakes a pending connect", arguments: [false, true])
	func sourceAddressLoss(removeAfterConnect: Bool) async {
		let stack = UserspaceStack()
		let clock = NetstackManualClock()
		await withTaskGroup(of: Void.self) { runner in
			runner.addTask {
				do throws(NetstackError) { try await stack.run(clock: clock) } catch {}
			}
			do throws(NetstackError) {
				try await stack.setAddresses(removeAfterConnect ? [tcpLocal.address] : [])
				await withTaskGroup(of: NetstackError?.self) { work in
					work.addTask {
						do throws(NetstackError) {
							try await stack.withTCPConnection(from: tcpLocal, to: tcpRemote) { _ in
								Issue.record("Unexpected connection")
								return ()
							}
							return nil
						} catch {
							return error
						}
					}
					for _ in 0..<10000 {
						if await stack.socketWaiterCount > 0 { break }
						await Task.yield()
					}
					if removeAfterConnect {
						#expect(await clock.waitForSleepers(1))
						do throws(NetstackError) { try await stack.setAddresses([]) } catch {
							Issue.record(error)
						}
					}
					for _ in 0..<10000 {
						if await stack.openTCPSocketCount == 0 { break }
						await Task.yield()
					}
					// Cancellation bounds the regression if the state-only transition
					// fails to wake the suspended connect; it must already have reset.
					work.cancelAll()
					#expect(await work.next() == .some(.connectionReset))
				}
			} catch {
				Issue.record(error)
			}
			runner.cancelAll()
		}
	}

	@Test("Cancellation joins pending connect and accept", arguments: [false, true])
	func cancellation(connect: Bool) async {
		let stack = UserspaceStack()
		let local = TCPEndpoint(address: .v4([100, 64, 0, 1]), port: 80)
		let remote = TCPEndpoint(address: .v4([100, 64, 0, 2]), port: 80)
		await withTaskGroup(of: Void.self) { runner in
			runner.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			do throws(NetstackError) { try await stack.setAddresses([local.address]) } catch {
				Issue.record(error)
			}
			await withTaskGroup(of: NetstackError?.self) { work in
				work.addTask {
					do throws(NetstackError) {
						if connect {
							try await stack.withTCPConnection(from: local, to: remote) { _ in
								Issue.record("Unexpected connection")
								return ()
							}
						} else {
							try await stack.withTCPListener(at: local) { listener throws(NetstackError) in
								try await listener.withConnection { _ in
									Issue.record("Unexpected accept")
									return ()
								}
							}
						}
						return nil
					} catch {
						return error
					}
				}
				for _ in 0..<10000 {
					if await stack.socketWaiterCount == 1 { break }
					await Task.yield()
				}
				let condition17 = await stack.socketWaiterCount == 1
				#expect(condition17)
				work.cancelAll()
				let condition18 = await work.next() == .some(.cancelled)
				#expect(condition18)
			}
			let condition19 = await stack.openTCPSocketCount == 0
			#expect(condition19)
			runner.cancelAll()
		}
		let condition20 = await stack.socketWaiterCount == 0
		#expect(condition20)
	}
}
