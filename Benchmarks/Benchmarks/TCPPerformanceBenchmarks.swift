// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Benchmark
import Compatibility
import Netstack
import Tunnel

/// Supplemental timing decomposition; the canonical Echo64 workloads stay unchanged.
enum TCPPerformanceBenchmarks {
	static func register() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000
		)
		for ipv6 in [false, true] {
			let inputs = tcpInputs(ipv6: ipv6)
			Benchmark("tcpDiagnostic.\(ipv6 ? 6 : 4).setup", configuration: configuration) { _ in
				var stack = StackInterface(configuration: .init())
				blackHole(connect(&stack, inputs: inputs, ipv6: ipv6))
			}
			// Keep the poll-only controls. The runner also asks for the next
			// deadline after polling, including when most sockets are idle.
			let passes = ipv6 ? [(0, false)] : [(0, false), (1000, false), (7, true), (1000, true)]
			for (idle, checkDeadline) in passes {
				// `idle` other connections waiting in SYN-SENT price the
				// runner's per-pass walk over every socket; diagnostic.
				var name = idle == 0 ? "established64" : "established64idle\(idle)"
				if checkDeadline { name += "Deadline" }
				Benchmark("tcpDiagnostic.\(ipv6 ? 6 : 4).\(name)", configuration: configuration) { benchmark in
					var stack = StackInterface(configuration: .init())
					let handle = connect(&stack, inputs: inputs, ipv6: ipv6, idle: idle)
					benchmark.startMeasurement()
					var total = 0
					for index in 1..<inputs.count {
						_ = stack.process(tcpInputPacket(inputs[index]), now: .zero)
						switch try! stack.receiveTCP(handle, maximumLength: nil) {
						case .data(let packet):
							total += packet.count
							precondition(try! stack.sendTCP(handle, bytes: packet.bytes) == 64)
						default: preconditionFailure("TCP diagnostic failed to receive")
						}
						let output = stack.pollTCP(now: .zero)
						if checkDeadline { blackHole(stack.nextTCPDeadline) }
						for index in output.indices { total += output[index].count }
					}
					benchmark.stopMeasurement()
					precondition(total == (ipv6 ? 12032 : 10752))
					blackHole(total)
				}
			}
		}
	}

	private static func connect(
		_ stack: inout StackInterface,
		inputs: [[UInt8]],
		ipv6: Bool,
		idle: Int = 0
	) -> TCPHandle {
		let local: IPAddress =
			ipv6 ? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) : .v4([127, 0, 0, 1])
		let remote: IPAddress =
			ipv6 ? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]) : .v4([127, 0, 0, 2])
		try! stack.setAddresses([local])
		let handle = try! stack.connectTCP(
			from: .init(address: local, port: 80),
			to: .init(address: remote, port: 49500)
		)
		// After the measured connection, which takes the fixed inputs' sequence.
		for port in 0..<idle {
			_ = try! stack.connectTCP(
				from: .init(address: local, port: UInt16(10_000 + port)),
				to: .init(address: remote, port: 443)
			)
		}
		// Every SYN leaves before the measured exchange, however output is bounded.
		while stack.pollTCP(now: .zero).count > 0 {}
		_ = stack.process(tcpInputPacket(inputs[0]), now: .zero)
		_ = stack.pollTCP(now: .zero)
		return handle
	}
}
