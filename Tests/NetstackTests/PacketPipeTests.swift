// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavioral coverage for ts_netstack_smoltcp::{netcore::Pipe, WakingPipe}.
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("ts_netstack_smoltcp packet pipe")
struct PacketPipeTests {
	@Test("Ready batches preserve ownership and append order", arguments: [0, 1, 64, 257])
	func readyBatches(_ count: Int) async throws {
		let (first, second) = PacketPipe.unbounded()
		var input = UniqueArray<Packet>()
		let expected = (0..<count).map { [UInt8($0 % 256)] }
		for bytes in expected { input.append(Packet(bytes.span)) }
		try await first.send(input)
		try await first.send(batch([42]))
		await first.close()
		#expect(try await read(second) == expected + [[42]])
		#expect(try await read(second) == nil)
	}

	@Test("Cancellation before a ready batch accepts no packets")
	func cancelledReadyBatch() async throws {
		let (first, second) = PacketPipe.unbounded()
		await withTaskGroup(of: NetstackError?.self) { group in
			group.cancelAll()
			group.addTask {
				do throws(NetstackError) {
					try await first.send(batch([1, 2, 3]))
					return nil
				} catch {
					return error
				}
			}
			#expect(await group.next() == .some(.cancelled))
		}
		await first.close()
		#expect(try await read(second) == nil)
	}

	@Test("Closed empty queues reject nonempty batches but retain empty-send behavior")
	func closedReadyBatch() async throws {
		let (first, second) = PacketPipe.unbounded()
		await first.close()
		await #expect(throws: NetstackError.closed) { try await first.send(batch([1])) }
		try await first.send(UniqueArray())
		#expect(try await read(second) == nil)
	}

	@Test("An overlapping receiver fails without consuming the first receiver's packet")
	func concurrentReceive() async throws {
		let (first, second) = PacketPipe.unbounded()
		try await withThrowingTaskGroup(of: [[UInt8]]?.self) { group in
			group.addTask { try await read(second) }
			await second.waitForReceiver()
			do throws(NetstackError) {
				_ = try await second.receive()
				Issue.record("Overlapping receive was accepted")
			} catch {
				#expect(error == .concurrentReceive)
			}
			try await first.send(batch([42]))
			#expect(try await group.next() == .some([[42]]))
		}
	}

	@Test("Closing wakes a blocked sender and preserves its accepted prefix")
	func closeBlockedSend() async throws {
		let (first, second) = PacketPipe.bounded(1)
		await withTaskGroup(of: NetstackError?.self) { group in
			group.addTask {
				var packets = UniqueArray<Packet>()
				packets.append(Packet([1].span))
				packets.append(Packet([2].span))
				do throws(NetstackError) {
					try await first.send(packets)
					return nil
				} catch {
					return error
				}
			}
			await first.waitForBackpressure()
			await first.close()
			#expect(await group.next() == .some(.closed))
		}
		#expect(try await read(second) == [[1]])
		#expect(try await read(second) == nil)
	}

	@Test("Bounded pipes suspend, resume and preserve each packet", arguments: [0, 1, 2])
	func bounded(_ capacity: Int) async throws {
		let (first, second) = PacketPipe.bounded(capacity)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				var input = UniqueArray<Packet>()
				for value: UInt8 in 0..<5 { input.append(Packet([value].span)) }
				try await first.send(input)
				await first.close()
			}
			await first.waitForBackpressure()
			var values: [[UInt8]] = []
			while let received = try await read(second) { values += received }
			#expect(values == [[0], [1], [2], [3], [4]])
			try await group.waitForAll()
		}
	}

	@Test("Cancelling a backpressured batch retains its accepted prefix")
	func cancelledSend() async throws {
		let (first, second) = PacketPipe.bounded(1)
		await withTaskGroup(of: NetstackError?.self) { group in
			group.addTask {
				var input = UniqueArray<Packet>()
				input.append(Packet([1].span))
				input.append(Packet([2].span))
				do throws(NetstackError) {
					try await first.send(input)
					return nil
				} catch {
					return error
				}
			}
			await first.waitForBackpressure()
			group.cancelAll()
			#expect(await group.next() == .some(.cancelled))
		}
		await first.close()
		#expect(try await read(second) == [[1]])
		#expect(try await read(second) == nil)
	}

	@Test("netcore::Pipe documentation example: bidirectional hello")
	func hello() async throws {
		let (first, second) = PacketPipe.unbounded()
		try await first.send(batch(Array("hello".utf8)))
		#expect(try await read(second) == [Array("hello".utf8)])
		try await second.send(batch([1, 2, 3]))
		#expect(try await read(first) == [[1, 2, 3]])
	}

	@Test("MTU is informational at the pipe; packet order and empty packets survive")
	func packets() async throws {
		let (first, second) = PacketPipe.unbounded()
		var packets = UniqueArray<Packet>()
		packets.append(Packet([UInt8]().span))
		packets.append(Packet([UInt8](repeating: 7, count: 1501).span))
		packets.append(Packet([9].span))
		try await first.send(packets)
		#expect(try await read(second) == [[], [UInt8](repeating: 7, count: 1501), [9]])
		await first.close()
		#expect(try await read(second) == nil)
	}

	@Test("Closing drains accepted packets before permanent EOF")
	func drain() async throws {
		let (first, second) = PacketPipe.unbounded()
		try await first.send(batch([1]))
		await first.close()
		#expect(try await read(second) == [[1]])
		#expect(try await read(second) == nil)
		#expect(try await read(second) == nil)
	}

	@Test("Cancellation wakes an empty receiver without closing its endpoint")
	func cancellation() async throws {
		let (first, second) = PacketPipe.unbounded()
		await withTaskGroup(of: NetstackError?.self) { group in
			group.addTask {
				do throws(NetstackError) {
					_ = try await second.receive()
					return nil
				} catch {
					return error
				}
			}
			await second.waitForReceiver()
			group.cancelAll()
			#expect(await group.next() == .some(.cancelled))
		}
		try await first.send(batch([2]))
		#expect(try await read(second) == [[2]])
	}

	private func batch(_ bytes: [UInt8]) -> UniqueArray<Packet> {
		var packets = UniqueArray<Packet>()
		packets.append(Packet(bytes.span))
		return packets
	}

	private func read(_ pipe: PacketPipe) async throws(NetstackError) -> [[UInt8]]? {
		let result = try await pipe.receive()
		guard let result = consume result else { return nil }
		var bytes: [[UInt8]] = []
		for i in 0..<result.count { bytes.append(snapshot(result[i])) }
		return bytes
	}

	private func snapshot(_ packet: borrowing Packet) -> [UInt8] {
		let bytes = packet.bytes
		return bytes.indices.map { bytes[$0] }
	}

	@Test("Batch admission queues whole batches below the high-water mark (N10)")
	func highWaterAdmission() async throws {
		let queue = PacketPipeQueue(capacity: nil, highWater: 2)
		var first = UniqueArray<Packet>()
		for value: UInt8 in 0..<3 { first.append(Packet([value].span)) }
		try await queue.send(first)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				var second = UniqueArray<Packet>()
				second.append(Packet([3].span))
				second.append(Packet([4].span))
				do throws(NetstackError) { try await queue.send(second) } catch { Issue.record(error) }
			}
			await queue.waitForBackpressure()
			do throws(NetstackError) {
				let drained = try await queue.receive()
				let drainedCount = drained?.count
				#expect(drainedCount == 3)
				let next = try await queue.receive()
				let nextCount = next?.count
				#expect(nextCount == 2)
			} catch {
				Issue.record(error)
			}
			await group.waitForAll()
		}
	}
}
