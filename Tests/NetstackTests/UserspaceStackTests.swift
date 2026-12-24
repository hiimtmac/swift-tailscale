// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Structured lifecycle regressions for ts_netstack_smoltcp::run and netcore control.
import BART
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("Userspace stack lifecycle")
struct UserspaceStackTests {
	@Test(
		"Ready ingress batches preserve reply order across fairness boundaries",
		arguments: [[130], [64, 66], [0, 64, 0, 66, 0]]
	)
	func ingressBatchOrder(batchSizes: [Int]) async throws {
		let local = UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1000)
		let remote = UDPEndpoint(address: .v4([127, 0, 0, 2]), port: 2000)
		var configuration = NetstackConfiguration()
		configuration.loopback = true
		var reference = StackInterface(configuration: configuration)
		var expected: [[UInt8]] = []
		for value: UInt8 in 0..<130 {
			let reply = reference.process(
				Packet.udpPacket(from: remote, to: local, bytes: [value]),
				now: .zero
			)
			for index in 0..<reply.count { expected.append(reply[index].udpBytes()) }
		}
		#expect(expected.count == 130)
		let stack = UserspaceStack(configuration: configuration)
		// Queue before the runner starts so both empty-queue ownership transfer
		// and appending behind a pending batch are exercised deterministically.
		var value: UInt8 = 0
		for size in batchSizes {
			var input = UniqueArray<Packet>()
			for _ in 0..<size {
				input.append(Packet.udpPacket(from: remote, to: local, bytes: [value]))
				value += 1
			}
			try await stack.send(input)
		}
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			do throws(NetstackError) {
				var actual: [[UInt8]] = []
				while actual.count < expected.count, let replies = try await stack.receive() {
					for index in 0..<replies.count { actual.append(replies[index].udpBytes()) }
				}
				#expect(actual == expected)
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
		}
	}

	@Test("Ingress rejects cancelled and closed callers but empty batches stay no-ops")
	func rejectedIngress() async throws {
		let stack = UserspaceStack()
		await withTaskGroup(of: Void.self) { group in
			group.cancelAll()
			group.addTask {
				do throws(NetstackError) {
					try await stack.send(UniqueArray<Packet>())
					var input = UniqueArray<Packet>()
					input.append(Packet([1].span))
					try await stack.send(input)
					Issue.record("Cancelled ingress was accepted")
				} catch {
					#expect(error == .cancelled)
				}
			}
		}
		await stack.close()
		try await stack.send(UniqueArray<Packet>())
		do throws(NetstackError) {
			var input = UniqueArray<Packet>()
			input.append(Packet([1].span))
			try await stack.send(input)
			Issue.record("Closed ingress was accepted")
		} catch {
			#expect(error == .closed)
		}
	}

	@Test("An owned connection attempt fails with timedOut after its SYN retries (N14)")
	func ownedConnectTimeout() async {
		var configuration = NetstackConfiguration()
		configuration.applyLivenessBounds()
		let clock = NetstackManualClock()
		let stack = UserspaceStack(configuration: configuration)
		let outcome = await withTaskGroup(of: NetstackError??.self) { group in
			group.addTask {
				do throws(NetstackError) { try await stack.run(clock: clock) } catch {}
				return nil
			}
			// Address commands wait for the runner, so set them once it runs.
			do throws(NetstackError) {
				try await stack.setAddresses([.v4([100, 64, 0, 1])])
			} catch {
				return NetstackError??.some(error)
			}
			// Nothing answers: the SYNs leave the stack and are dropped.
			group.addTask {
				do throws(NetstackError) {
					while let packets = try await stack.receive() { _ = consume packets }
				} catch {}
				return nil
			}
			// Each retransmission waits on the clock; advance past it.
			group.addTask {
				while await clock.waitForSleepers(1) { await clock.advance(by: .seconds(60)) }
				return nil
			}
			group.addTask {
				do throws(NetstackError) {
					let stream = try await stack.openTCPConnection(
						fromAddress: .v4([100, 64, 0, 1]),
						to: TCPEndpoint(address: .v4([100, 64, 0, 9]), port: 80)
					)
					await stream.close()
					return .some(nil)
				} catch {
					return .some(error)
				}
			}
			defer { group.cancelAll() }
			while let result = await group.next() {
				if let result { return result }
			}
			return nil
		}
		#expect(outcome == .some(.timedOut))
	}

	@Test("Fragment deadlines use the injected clock while address commands remain responsive")
	func fragmentDeadline() async throws {
		let clock = NetstackManualClock()
		let stack = UserspaceStack()
		await withTaskGroup(of: NetstackError?.self) { group in
			group.addTask {
				do throws(NetstackError) {
					try await stack.run(clock: clock)
					return nil
				} catch {
					return error
				}
			}
			do {
				try await stack.setAddresses([.v4([127, 0, 0, 1])])
				let record = InterfacePackets.text.split(separator: "\n").first {
					$0.contains("test_raw_socket_rx_fragmentation|")
				}!
				let hex = record.split(separator: "|", omittingEmptySubsequences: false)[4].split(
					separator: ","
				)[0]
				let digits = Array(hex.utf8)
				let bytes = stride(from: 0, to: digits.count, by: 2).map {
					UInt8(String(decoding: digits[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
				}
				var batch = UniqueArray<Packet>()
				batch.append(Packet(bytes.span))
				try await stack.send(batch)
				#expect(await clock.waitForSleepers(1))
				#expect(await stack.fragmentReassemblyActive)
				try await stack.setAddresses([.v4([127, 0, 0, 2])])
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .seconds(30))
				try await stack.setAddresses([])
				#expect(await stack.fragmentReassemblyActive)
				await clock.advance(by: .microseconds(1))
				try await stack.setAddresses([])
				#expect(await !stack.fragmentReassemblyActive)
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
			#expect(await group.next() == .some(.cancelled))
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Closing the stack ends its runner without waiting for a pending timer")
	func closeWithPendingTimer() async throws {
		let clock = NetstackManualClock()
		let stack = UserspaceStack()
		await withTaskGroup(of: NetstackError?.self) { group in
			group.addTask {
				do throws(NetstackError) {
					try await stack.run(clock: clock)
					return nil
				} catch {
					return error
				}
			}
			group.addTask {
				do throws(NetstackError) {
					try await stack.setAddresses([tcpLocal.address])
					// The unanswered SYN arms a retransmission timer.
					_ = try await stack.openTCPConnection(from: tcpLocal, to: tcpRemote)
					return nil
				} catch {
					return error
				}
			}
			#expect(await clock.waitForSleepers(1))
			await stack.close()
			// The clock never advances and the parent is never cancelled.
			#expect(await group.next() == .some(.closed))
			#expect(await group.next() == .some(.closed))
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Each reassembly slot expires 30 s after its own first fragment (N9)")
	func perSlotFragmentDeadlines() async throws {
		let clock = NetstackManualClock()
		let stack = UserspaceStack()
		await withTaskGroup(of: NetstackError?.self) { group in
			group.addTask {
				do throws(NetstackError) {
					try await stack.run(clock: clock)
					return nil
				} catch {
					return error
				}
			}
			do {
				let address: IPAddress = .v4([127, 0, 0, 1])
				try await stack.setAddresses([address])
				var first = UniqueArray<Packet>()
				try first.append(Packet.ipv4Fragment(source: 2, identification: 1, offset: 0, more: true, count: 24))
				try await stack.send(first)
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .seconds(10))
				var second = UniqueArray<Packet>()
				try second.append(Packet.ipv4Fragment(source: 3, identification: 2, offset: 0, more: true, count: 24))
				try await stack.send(second)
				// A command completes in the runner iteration that also takes earlier ingress.
				try await stack.setAddresses([address])
				#expect(await stack.fragmentReassemblyCount == 2)
				await clock.advance(by: .seconds(20) + .microseconds(1))
				try await stack.setAddresses([address])
				#expect(await stack.fragmentReassemblyCount == 1)
				await clock.advance(by: .seconds(10))
				try await stack.setAddresses([address])
				#expect(await stack.fragmentReassemblyCount == 0)
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
			#expect(await group.next() == .some(.cancelled))
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test(
		"Ingress beyond the limit is dropped and counted, keeping the earliest packets (N10)",
		arguments: [[3, 3], [6], [4, 1], [0, 2, 2, 2]]
	)
	func ingressLimit(batchSizes: [Int]) async throws {
		let local = UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1000)
		let remote = UDPEndpoint(address: .v4([127, 0, 0, 2]), port: 2000)
		var configuration = NetstackConfiguration()
		configuration.loopback = true
		configuration.inputPacketLimit = 4
		var reference = StackInterface(configuration: configuration)
		var expected: [[UInt8]] = []
		for value: UInt8 in 0..<4 {
			let reply = reference.process(Packet.udpPacket(from: remote, to: local, bytes: [value]), now: .zero)
			for index in 0..<reply.count { expected.append(reply[index].udpBytes()) }
		}
		let stack = UserspaceStack(configuration: configuration)
		var value: UInt8 = 0
		for size in batchSizes {
			var input = UniqueArray<Packet>()
			for _ in 0..<size {
				input.append(Packet.udpPacket(from: remote, to: local, bytes: [value]))
				value += 1
			}
			try await stack.send(input)
		}
		#expect(await stack.droppedIngressPackets == UInt64(Int(value) - 4))
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			do throws(NetstackError) {
				var actual: [[UInt8]] = []
				while actual.count < expected.count, let replies = try await stack.receive() {
					for index in 0..<replies.count { actual.append(replies[index].udpBytes()) }
				}
				#expect(actual == expected)
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
		}
	}

	@Test("The runner waits at the output high-water mark and loses no reply (N10)")
	func outputHighWater() async throws {
		let local = UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1000)
		let remote = UDPEndpoint(address: .v4([127, 0, 0, 2]), port: 2000)
		var configuration = NetstackConfiguration()
		configuration.loopback = true
		configuration.outputPacketHighWater = 64
		let stack = UserspaceStack(configuration: configuration)
		var input = UniqueArray<Packet>()
		for value: UInt8 in 0..<130 {
			input.append(Packet.udpPacket(from: remote, to: local, bytes: [value]))
		}
		try await stack.send(input)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			// The first 64 replies fill the queue; the runner then waits before the next batch.
			await stack.waitForOutputBackpressure()
			do throws(NetstackError) {
				var counts: [Int] = []
				var total = 0
				while total < 130, let replies = try await stack.receive() {
					counts.append(replies.count)
					total += replies.count
				}
				#expect(counts.first == 64)
				#expect(total == 130)
			} catch {
				Issue.record(error)
			}
			#expect(await stack.droppedIngressPackets == 0)
			group.cancelAll()
		}
	}

	@Test(
		"Address commands wake an idle runner; cancellation closes receive and rejects restart",
		arguments: [0, 1, 32, -1]
	)
	func lifecycle(_ capacity: Int) async throws {
		var configuration = NetstackConfiguration()
		configuration.commandCapacity = capacity < 0 ? nil : capacity
		let stack = UserspaceStack(configuration: configuration)
		await withTaskGroup(of: NetstackError?.self) { group in
			group.addTask {
				do throws(NetstackError) {
					try await stack.run(clock: ContinuousClock())
					return nil
				} catch {
					return error
				}
			}
			do {
				try await stack.setAddresses([.v4([100, 64, 0, 1])])
				#expect(await stack.interfaceAddresses == [.v4([100, 64, 0, 1])])
				do throws(NetstackError) {
					try await stack.setAddresses([
						.v4([100, 64, 0, 2]), .v4([100, 64, 0, 3]), .v4([100, 64, 0, 4]),
					])
					Issue.record("Expected capacity error")
				} catch {
					#expect(error == .bufferFull)
				}
				#expect(await stack.interfaceAddresses == [.v4([100, 64, 0, 2]), .v4([100, 64, 0, 3])])
				try await stack.setAddresses([])
				#expect(await stack.interfaceAddresses.isEmpty)
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
			#expect(await group.next() == .some(.cancelled))
		}
		let end = try await stack.receive()
		if case .some = consume end { Issue.record("Expected closed output") }
		do {
			try await stack.run(clock: ContinuousClock())
			Issue.record("Allowed repeated start")
		} catch {
			#expect(error == .alreadyStarted)
		}
	}

	@Test("A cancelled control caller does not strand the command queue")
	func cancelledControl() async {
		let stack = UserspaceStack()
		await withTaskGroup(of: NetstackError?.self) { group in
			group.cancelAll()
			group.addTask {
				do throws(NetstackError) {
					try await stack.setAddresses([])
					return nil
				} catch {
					return error
				}
			}
			#expect(await group.next() == .some(.cancelled))
		}
		await stack.close()
	}
}
