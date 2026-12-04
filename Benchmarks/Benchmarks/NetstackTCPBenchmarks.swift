// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Same active stream, packet sequence and buffer limits as netstack_benchmark.rs.
import BART
import Benchmark
import Compatibility
import Netstack
import Tunnel
import Wire

func tcpInputs(ipv6: Bool) -> [[UInt8]] {
	let ip: PacketIPHeader =
		ipv6
		? .ipv6(
			.init(
				source: [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
				destination: [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
			)
		)
		: .ipv4(.init(source: [127, 0, 0, 2], destination: [127, 0, 0, 1]))
	return (-1..<64).map { index in
		var tcp = TCPHeader(
			sourcePort: 49500,
			destinationPort: 80,
			sequenceNumber: UInt32(bitPattern: -10001) &+ UInt32(index < 0 ? 0 : 1 + index * 64),
			windowSize: 16384
		)
		tcp.syn = index < 0
		tcp.psh = index >= 0
		tcp.ack = true
		tcp.acknowledgmentNumber = 0xfdec_f8a3 &+ UInt32(max(0, index) * 64)
		let payload = [UInt8](repeating: 42, count: index < 0 ? 0 : 64)
		let builder = PacketBuilder(ip: ip, transport: .tcp(tcp))
		var bytes = UniqueArray<UInt8>(capacity: 124)
		try! bytes.edit { try builder.write(payload: payload.span, to: &$0) }
		return bytes.indices.map { bytes[$0] }
	}
}

func tcpInputPacket(_ bytes: borrowing [UInt8]) -> Packet {
	Packet(bytes.span)
}

@inline(never)
private func tcpEcho(
	_ inputs: [[UInt8]],
	ipv6: Bool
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
		switch try! stack.receiveTCP(handle, maximumLength: nil) {
		case .data(let packet):
			total += packet.count
			precondition(try! stack.sendTCP(handle, bytes: packet.bytes) == 64)
		default: preconditionFailure("TCP benchmark failed to receive")
		}
		let output = stack.pollTCP(now: .zero)
		for index in 0..<output.count { total += output[index].count }
	}
	return total
}

extension Runner {
	static func registerNetstackTCPBenchmarks(configuration: Benchmark.Configuration) {
		for ipv6 in [false, true] {
			let inputs = tcpInputs(ipv6: ipv6)
			precondition(tcpEcho(inputs, ipv6: ipv6) == (ipv6 ? 12032 : 10752))
			Benchmark("netstack.tcp\(ipv6 ? 6 : 4)Echo64", configuration: configuration) { _ in
				blackHole(tcpEcho(inputs, ipv6: ipv6))
			}
		}
	}
}
