// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Benchmark
import Compatibility
import Netstack
import Tunnel

/// Datagram delivery to one UDP socket while other sockets on the same stack
/// wait for their own datagrams: each delivery should resume only its receiver.
/// The zero-waiter case is the control.
enum UDPWaiterBenchmarks {
	static let address = IPAddress.v4([127, 0, 0, 1])

	static func register(configuration: Benchmark.Configuration) {
		// 127.0.0.2:49500 -> 127.0.0.1:53 with a 64-byte payload.
		let input = udpBenchmarkInput(ipv6: false)
		for idle in [0, 64] {
			Benchmark("sync.udpWaiters\(idle)x256", configuration: configuration) { _ in
				let received = await run(input: input, idle: idle)
				precondition(received == 256 * 64)
				blackHole(received)
			}
		}
	}

	private static func run(
		input: [UInt8],
		idle: Int
	) async -> Int {
		let stack = UserspaceStack()
		return await withTaskGroup(of: Int.self) { group in
			group.addTask {
				do throws(NetstackError) {
					try await stack.run(clock: ContinuousClock())
				} catch {
					precondition(error == .cancelled)
				}
				return 0
			}
			try! await stack.setAddresses([address])
			for index in 0..<idle {
				group.addTask {
					do throws(NetstackError) {
						try await stack.withUDPSocket(at: .init(address: address, port: UInt16(1000 + index))) {
							socket throws(NetstackError) in
							_ = try await socket.receive()
						}
						preconditionFailure("an idle socket received a datagram")
					} catch {
						precondition(error == .cancelled || error == .closed)
					}
					return 0
				}
			}
			let received = try! await stack.withUDPSocket(at: .init(address: address, port: 53)) {
				socket throws(NetstackError) -> Int in
				var bytes = 0
				for _ in 0..<256 {
					var batch = UniqueArray<Packet>(capacity: 1)
					batch.append(Packet(input.span))
					try await stack.send(batch)
					let datagram = try await socket.receive()
					bytes += datagram.payload.count
				}
				return bytes
			}
			group.cancelAll()
			return received
		}
	}
}
