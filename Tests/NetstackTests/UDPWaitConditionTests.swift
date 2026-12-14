// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Testing
import Tunnel
import Wire

@testable import Netstack

@Suite("UDP receive readiness and selective wakeups")
struct UDPWaitConditionTests {
	@Test("A UDP receiver is ready for its own datagram, closure or a stale handle only")
	func receiveReadiness() throws {
		var stack = StackInterface(configuration: .init())
		let address = IPAddress.v4([127, 0, 0, 1])
		try stack.setAddresses([address])
		let handle = try stack.bindUDP(.init(address: address, port: 53))
		let other = try stack.bindUDP(.init(address: address, port: 54))
		let idle = stack.socketWaitIsReady(.udpReceive(handle))
		#expect(!idle)
		_ = stack.process(try datagram(toPort: 53), now: .zero)
		let delivered = stack.socketWaitIsReady(.udpReceive(handle))
		let otherReady = stack.socketWaitIsReady(.udpReceive(other))
		#expect(delivered)
		#expect(!otherReady)
		let payload = try stack.receiveUDPBytes(handle)?.payload
		#expect(payload == [42, 42, 42, 42])
		let drained = stack.socketWaitIsReady(.udpReceive(handle))
		#expect(!drained)
		try stack.closeUDP(handle)
		let closed = stack.socketWaitIsReady(.udpReceive(handle))
		#expect(closed)
		// The slot's next socket has a new generation; the old handle stays ready.
		let reused = try stack.bindUDP(.init(address: address, port: 53))
		#expect(reused.index == handle.index)
		let stale = stack.socketWaitIsReady(.udpReceive(handle))
		let fresh = stack.socketWaitIsReady(.udpReceive(reused))
		#expect(stale)
		#expect(!fresh)
	}

	@Test("Padding left by a failed append is not a readable datagram")
	func paddingIsNotAPacket() {
		var buffer = RawPacketBuffer(byteCapacity: 10, messageCapacity: 2)
		let four = [UInt8](repeating: 7, count: 4)
		let first = buffer.append(four.span)
		let second = buffer.append(four.span)
		#expect(first && second)
		_ = buffer.take(as: [UInt8].self)
		// The wrap appends a padding entry, then finds no descriptor for the message.
		let wrapped = buffer.append(four.span)
		#expect(!wrapped)
		let queued = buffer.hasPacket
		#expect(queued)
		let taken = buffer.take(as: [UInt8].self)
		#expect(taken == four)
		let paddingOnly = buffer.hasPacket
		#expect(!paddingOnly)
		let none = buffer.take(as: [UInt8].self)
		#expect(none == nil)
	}

	@Test("Traffic to one socket leaves another socket's receiver waiting", .timeLimit(.minutes(1)))
	func idleReceiverStaysWaiting() async {
		let stack = UserspaceStack()
		let address = IPAddress.v4([127, 0, 0, 1])
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {
					#expect(error == .cancelled || error == .closed)
				}
			}
			do throws(NetstackError) {
				try await stack.setAddresses([address])
				group.addTask {
					do throws(NetstackError) {
						try await stack.withUDPSocket(at: .init(address: address, port: 54)) {
							socket throws(NetstackError) in
							_ = try await socket.receive()
						}
						Issue.record("the idle socket received a datagram")
					} catch {
						#expect(error == .cancelled || error == .closed)
					}
				}
				try await stack.withUDPSocket(at: .init(address: address, port: 53)) { socket throws(NetstackError) in
					while await stack.socketWaiterCount == 0 { await Task.yield() }
					for _ in 0..<8 {
						var batch = UniqueArray<Packet>(capacity: 1)
						batch.append(try! datagram(toPort: 53))
						try await stack.send(batch)
						let received = try await socket.receive()
						#expect(received.payload.udpBytes() == [42, 42, 42, 42])
						// The idle receiver keeps its registration: it was not resumed.
						#expect(await stack.socketWaiterCount == 1)
					}
				}
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
		}
	}

	private func datagram(toPort port: UInt16) throws -> Packet {
		let builder = PacketBuilder(
			ip: .ipv4(.init(source: [127, 0, 0, 2], destination: [127, 0, 0, 1])),
			transport: .udp(sourcePort: 49500, destinationPort: port)
		)
		var bytes = UniqueArray<UInt8>(capacity: 32)
		try bytes.edit { try builder.write(payload: [UInt8](repeating: 42, count: 4).span, to: &$0) }
		return Packet(bytes.span)
	}
}
