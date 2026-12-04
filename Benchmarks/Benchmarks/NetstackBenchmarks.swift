// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched operations/packets: standalone/netstack_benchmark.rs.
import BART
import Benchmark
import Compatibility
import Netstack
import Tunnel
import Wire

private func netstackInput(
	destination: UInt8 = 1,
	fragment: Int? = nil
) -> [UInt8] {
	var header = IPv4Header(source: [127, 0, 0, 2], destination: [127, 0, 0, destination])
	if let fragment {
		header.identification = 0x1234
		header.dontFragment = false
		header.moreFragments = fragment == 0
		header.fragmentOffset = fragment == 0 ? 0 : 3
	}
	let payload = [UInt8](
		repeating: fragment == 1 ? 0xbb : 0xaa,
		count: fragment == nil ? 64 : fragment == 0 ? 24 : 6
	)
	let builder = PacketBuilder(ip: .ipv4(header), transport: .raw(protocolNumber: 99))
	var bytes = UniqueArray<UInt8>(capacity: 20 + payload.count)
	try! bytes.edit { try builder.write(payload: payload.span, to: &$0) }
	return bytes.indices.map { bytes[$0] }
}

@inline(never)
private func netstackProcess(
	_ input: Span<UInt8>,
	second: Span<UInt8> = Span()
) -> Int {
	var stack = StackInterface(configuration: .init())
	try! stack.setAddresses([.v4([127, 0, 0, 1])])
	let raw = second.isEmpty ? nil : stack.openRaw(ipv4: true, protocolNumber: 99)
	var result = 0
	for _ in 0..<(raw == nil ? 64 : 32) {
		let output = stack.process(Packet(input), now: .zero)
		for i in 0..<output.count { result += output[i].count }
		if let raw {
			_ = stack.process(Packet(second), now: .zero)
			if let packet = try! stack.receiveRaw(raw) { result += packet.count }
		}
	}
	return result
}

private func netstackPipe(_ input: [UInt8]) async -> Int {
	let (first, second) = PacketPipe.unbounded()
	var batch = UniqueArray<Packet>()
	for _ in 0..<64 { batch.append(Packet(input.span)) }
	try! await first.send(batch)
	let received = try! await second.receive()
	guard let received = consume received else { return 0 }
	var result = 0
	for i in 0..<received.count { result += received[i].count }
	return result
}

func udpBenchmarkInput(ipv6: Bool) -> [UInt8] {
	let ip: PacketIPHeader =
		ipv6
		? .ipv6(
			.init(
				source: [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
				destination: [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
			)
		)
		: .ipv4(.init(source: [127, 0, 0, 2], destination: [127, 0, 0, 1]))
	let builder = PacketBuilder(ip: ip, transport: .udp(sourcePort: 49500, destinationPort: 53))
	var bytes = UniqueArray<UInt8>(capacity: 112)
	try! bytes.edit { try builder.write(payload: [UInt8](repeating: 42, count: 64).span, to: &$0) }
	return bytes.indices.map { bytes[$0] }
}

@inline(never)
private func netstackUDP(
	_ input: Span<UInt8>,
	ipv6: Bool
) -> Int {
	var stack = StackInterface(configuration: .init())
	let address: IPAddress =
		ipv6
		? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) : .v4([127, 0, 0, 1])
	try! stack.setAddresses([address])
	let handle = try! stack.bindUDP(.init(address: address, port: 53))
	var result = 0
	for _ in 0..<64 {
		_ = stack.process(Packet(input), now: .zero)
		let received = try! stack.receiveUDP(handle)!
		result += received.payload.count
		precondition(try! stack.sendUDP(handle, to: received.remote, payload: received.payload.bytes))
		let packets = stack.pollUDP()
		for i in 0..<packets.count { result += packets[i].count }
	}
	return result
}

extension Runner {
	static func registerNetstackBenchmarks() {
		let config = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		Runner.registerNetstackTCPBenchmarks(configuration: config)
		ArrayReceiveBenchmarks.register(configuration: config)
		let local = netstackInput()
		let foreign = netstackInput(destination: 3)
		let firstFragment = netstackInput(fragment: 0)
		let lastFragment = netstackInput(fragment: 1)
		precondition(netstackProcess(local.span) == 7168)
		precondition(netstackProcess(foreign.span) == 0)
		precondition(netstackProcess(firstFragment.span, second: lastFragment.span) == 1600)
		Benchmark("netstack.unreachable64", configuration: config) { _ in
			blackHole(netstackProcess(local.span.extracting(..<identity(local.count))))
		}
		Benchmark("netstack.discard64", configuration: config) { _ in
			blackHole(netstackProcess(foreign.span.extracting(..<identity(foreign.count))))
		}
		Benchmark("netstack.reassemble32", configuration: config) { _ in
			blackHole(netstackProcess(firstFragment.span, second: lastFragment.span))
		}
		Benchmark("netstack.pipe64", configuration: config) { _ in
			let result = await netstackPipe(local)
			precondition(result == 5376)
			blackHole(result)
		}
		for ipv6 in [false, true] {
			let input = udpBenchmarkInput(ipv6: ipv6)
			precondition(netstackUDP(input.span, ipv6: ipv6) == (ipv6 ? 11264 : 9984))
			Benchmark("netstack.udp\(ipv6 ? 6 : 4)Echo64", configuration: config) { _ in
				blackHole(netstackUDP(input.span.extracting(..<identity(input.count)), ipv6: ipv6))
			}
		}
	}
}
