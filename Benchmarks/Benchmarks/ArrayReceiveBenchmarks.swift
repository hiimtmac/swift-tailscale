// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Benchmark
import Compatibility
import Netstack
import Tunnel

/// Existing echo inputs with application array ownership. The snapshot control
/// retains the former Packet-to-array boundary; direct reads allocate the final
/// array in the receive ring. Compare both against the same native Rust echo.
enum ArrayReceiveBenchmarks {
	static func register(configuration: Benchmark.Configuration) {
		for ipv6 in [false, true] {
			let udp = udpBenchmarkInput(ipv6: ipv6)
			let tcp = tcpInputs(ipv6: ipv6)
			for direct in [false, true] {
				let suffix = direct ? "Array" : "ArraySnapshot"
				precondition(udpEcho(udp.span, ipv6: ipv6, direct: direct) == (ipv6 ? 11264 : 9984))
				precondition(tcpEcho(tcp, ipv6: ipv6, direct: direct) == (ipv6 ? 12032 : 10752))
				Benchmark("netstack.udp\(ipv6 ? 6 : 4)\(suffix)Echo64", configuration: configuration) { _ in
					blackHole(udpEcho(udp.span.extracting(..<identity(udp.count)), ipv6: ipv6, direct: direct))
				}
				Benchmark("netstack.tcp\(ipv6 ? 6 : 4)\(suffix)Echo64", configuration: configuration) { _ in
					blackHole(tcpEcho(tcp, ipv6: ipv6, direct: direct))
				}
			}
		}
	}

	@inline(never)
	private static func udpEcho(
		_ input: Span<UInt8>,
		ipv6: Bool,
		direct: Bool
	) -> Int {
		var stack = StackInterface(configuration: .init())
		let address: IPAddress =
			ipv6 ? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) : .v4([127, 0, 0, 1])
		try! stack.setAddresses([address])
		let handle = try! stack.bindUDP(.init(address: address, port: 53))
		var result = 0
		for _ in 0..<64 {
			_ = stack.process(Packet(input), now: .zero)
			let bytes: [UInt8]
			let remote: UDPEndpoint
			if direct {
				let received = try! stack.receiveUDPBytes(handle)!
				bytes = received.payload
				remote = received.remote
			} else {
				let received = try! stack.receiveUDP(handle)!
				bytes = received.payload.copiedBytes()
				remote = received.remote
			}
			result += bytes.count
			precondition(try! stack.sendUDP(handle, to: remote, payload: bytes.span))
			let packets = stack.pollUDP()
			for index in 0..<packets.count { result += packets[index].count }
		}
		return result
	}

	@inline(never)
	private static func tcpEcho(
		_ inputs: [[UInt8]],
		ipv6: Bool,
		direct: Bool
	) -> Int {
		var stack = StackInterface(configuration: .init())
		let local: IPAddress =
			ipv6 ? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) : .v4([127, 0, 0, 1])
		let remote: IPAddress =
			ipv6 ? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]) : .v4([127, 0, 0, 2])
		try! stack.setAddresses([local])
		let handle = try! stack.connectTCP(
			from: .init(address: local, port: 80),
			to: .init(address: remote, port: 49500)
		)
		_ = stack.pollTCP(now: .zero)
		_ = stack.process(tcpInputPacket(inputs[0]), now: .zero)
		_ = stack.pollTCP(now: .zero)
		var total = 0
		for index in 1..<inputs.count {
			_ = stack.process(tcpInputPacket(inputs[index]), now: .zero)
			let bytes: [UInt8]
			if direct {
				switch try! stack.receiveTCPBytes(handle, maximumLength: nil) {
				case .data(let received): bytes = received
				default: preconditionFailure("TCP array benchmark failed to receive")
				}
			} else {
				switch try! stack.receiveTCP(handle, maximumLength: nil) {
				case .data(let received): bytes = received.copiedBytes()
				default: preconditionFailure("TCP snapshot benchmark failed to receive")
				}
			}
			total += bytes.count
			precondition(try! stack.sendTCP(handle, bytes: bytes.span) == 64)
			let output = stack.pollTCP(now: .zero)
			for index in 0..<output.count { total += output[index].count }
		}
		return total
	}
}
