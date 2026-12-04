// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_netstack_smoltcp/tests/udp.rs::cancel_safety at
// f75435fe7f523776f0118aa640148a58696a4668 (BSD-3-Clause).
import BART
import Testing
import Tunnel

@testable import Netstack

@Suite("ts_netstack_smoltcp::tests::udp", .timeLimit(.minutes(1)))
struct UDPCancellationTests {
	@Test("cancel_safety")
	func cancelSafety() async throws {
		var configuration = NetstackConfiguration()
		configuration.loopback = true
		let stack = UserspaceStack(configuration: configuration)
		try await stack.checkAbandonedUDPReceive()
		#expect(await stack.openUDPSocketCount == 0)
		#expect(await stack.socketWaiterCount == 0)
	}
}

extension UserspaceStack {
	fileprivate func checkAbandonedUDPReceive() async throws(NetstackError) {
		let local = UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1000)
		let handle = try interface.bindUDP(local)
		defer {
			do {
				try closeUDPSocket(handle)
			} catch {
				Issue.record(error)
			}
		}
		await withTaskGroup(of: NetstackError?.self) { group in
			group.addTask {
				do throws(NetstackError) {
					_ = try await self.receiveUDP(handle, maximumLength: nil)
					return nil
				} catch {
					return error
				}
			}
			for _ in 0..<10_000 {
				if socketWaiterCount == 1 { break }
				await Task.yield()
			}
			#expect(socketWaiterCount == 1)
			// Cancellation and packet delivery share this actor turn. The abandoned
			// receive cannot resume until the datagram is already buffered, which
			// tests the cancellation-before-dequeue rule without scheduler timing.
			group.cancelAll()
			let packet: [UInt8] = [
				0x45, 0x00, 0x00, 0x1e, 0x12, 0x34, 0x40, 0x00, 0x40, 0x11, 0x2a, 0x99, 0x7f, 0x00, 0x00,
				0x01, 0x7f, 0x00, 0x00, 0x01, 0x03, 0xe9, 0x03, 0xe8, 0x00, 0x0a, 0x00, 0x00, 0x68, 0x69,
			]
			_ = interface.process(Packet(packet.span), now: .zero)
			signalSocketChange()
			#expect(await group.next() == .some(.cancelled))
		}
		#expect(socketWaiterCount == 0)
		// A synchronous fresh read fails promptly if the abandoned receive ate
		// the only packet, instead of hanging while waiting for another packet.
		guard let datagram = try interface.receiveUDP(handle) else {
			Issue.record("The cancelled receive consumed the next datagram")
			return
		}
		#expect(datagram.remote == UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1001))
		#expect(datagram.payload.udpBytes() == Array("hi".utf8))
		#expect(try interface.receiveUDP(handle) == nil)
	}
}
