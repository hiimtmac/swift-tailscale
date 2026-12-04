// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Compatibility
import Netstack
import Tunnel

enum StackIngressBenchmarks {
	static func register(configuration: Benchmark.Configuration) {
		let input = udpBenchmarkInput(ipv6: false)
		var settings = NetstackConfiguration()
		settings.loopback = true
		var reference = StackInterface(configuration: settings)
		let replies = reference.process(Packet(input.span), now: .zero)
		precondition(replies.count == 1)
		let expected = snapshot(replies[0])
		Benchmark("sync.stackIngress16x64", configuration: configuration) { _ in
			await run(input: input, expected: expected)
		}
	}

	private static func run(
		input: [UInt8],
		expected: [UInt8]
	) async {
		var settings = NetstackConfiguration()
		settings.loopback = true
		let stack = UserspaceStack(configuration: settings)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(NetstackError) {
					try await stack.run(clock: ContinuousClock())
				} catch {
					precondition(error == .cancelled)
				}
			}
			for _ in 0..<16 {
				var batch = UniqueArray<Packet>(capacity: 64)
				for _ in 0..<64 { batch.append(Packet(input.span)) }
				try! await stack.send(batch)
				var count = 0
				while count < 64 {
					let replies = try! await stack.receive()!
					for index in replies.indices {
						check(replies[index], expected: expected)
					}
					count += replies.count
				}
				precondition(count == 64)
				blackHole(count)
			}
			group.cancelAll()
		}
	}

	private static func snapshot(_ packet: borrowing Packet) -> [UInt8] {
		Array(copying: packet.bytes)
	}

	private static func check(
		_ packet: borrowing Packet,
		expected: [UInt8]
	) {
		let bytes = packet.bytes
		precondition(bytes.count == expected.count)
		for offset in bytes.indices { precondition(bytes[offset] == expected[offset]) }
	}
}
