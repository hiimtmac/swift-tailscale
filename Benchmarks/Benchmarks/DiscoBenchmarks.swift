// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Benchmark
import Disco
import Keys

// Keep the per-message call visible in both languages. These measure wire
// parsing/writing only, with setup and input ownership outside measurement.
@inline(never)
private func discoRead(
	_ bytes: Span<UInt8>,
	kind: Int
) -> Int {
	switch kind {
	case 0:
		let header = try! Header(bytes)
		return Int(header.senderPublicKey.bytes[0]) + Int(header.nonce[23])
	case 1:
		let ping = try! Plaintext(bytes).ping()
		return Int(ping.transactionID[0]) + Int(ping.nodeKey.bytes[0]) + ping.padding.count
	case 2:
		let pong = try! Plaintext(bytes).pong()
		return Int(pong.transactionID[0]) + Int(pong.source.addressV6[0]) + Int(pong.source.port)
	case 3:
		let cmm = try! Plaintext(bytes).callMeMaybe()
		var total = cmm.count
		for i in 0..<cmm.count {
			let endpoint = cmm[i]
			total += Int(endpoint.port) + Int(endpoint.addressV6[0])
		}
		return total
	default:
		let packet = try! Packet(bytes)
		return Int(packet.header.senderPublicKey.bytes[0]) + Int(packet.tag[0])
			+ packet.ciphertext.count
	}
}

@inline(never)
private func discoChecksum(_ bytes: Span<UInt8>) -> Int {
	var total = bytes.count
	// Match Rust's release-mode `sum`, which wraps rather than trapping.
	#if APPLE_26_SUBSTITUTES
		for index in bytes.indices {
			let byte = bytes[index]
			total &+= Int(byte)
		}
	#else
		for byte in bytes { total &+= Int(byte) }
	#endif
	return total
}

@inline(never)
private func discoWrite(kind: Int) -> Int {
	withTemporaryAllocation(of: UInt8.self, capacity: 146) { output in
		let header = Header(
			senderPublicKey: .init(bytes: .init(repeating: 9)),
			nonce: .init(repeating: 8)
		)
		let endpoint = Endpoint(address: .v6(.init(repeating: 7)), port: 1234)
		let tx = InlineArray<12, UInt8>(repeating: 7)
		let padding = InlineArray<32, UInt8>(repeating: 0)
		let endpoints = InlineArray<8, Endpoint>(repeating: endpoint)
		let sealed = InlineArray<48, UInt8>(repeating: 7)
		switch kind {
		case 0: try! header.write(to: &output)
		case 1:
			let ping = Ping(
				transactionID: tx,
				nodeKey: .init(bytes: .init(repeating: 9)),
				padding: padding.span
			)
			try! ping.write(to: &output)
		case 2: try! Pong(transactionID: tx, source: endpoint).write(to: &output)
		case 3: try! CallMeMaybe.write(endpoints: endpoints.span, to: &output)
		default: try! Packet.write(header: header, sealedBody: sealed.span, to: &output)
		}
		return discoChecksum(output.span)
	}
}

extension Runner {
	static func registerDiscoBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		// Diagnostic controls: quantify the barrier and output-observation costs
		// separately; never subtract them from, or replace, the retained wire results.
		Benchmark("discoControl.selector64", configuration: configuration) { _ in
			var total = 0
			for _ in 0..<64 { total += identity(3) }
			blackHole(total)
		}
		let controlBytes = [UInt8](repeating: 7, count: 146)
		Benchmark("discoControl.checksum146x64", configuration: configuration) { _ in
			var total = 0
			for _ in 0..<64 {
				total += discoChecksum(controlBytes.span.extracting(..<identity(146)))
			}
			blackHole(total)
		}
		let header: [UInt8] =
			[0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac]
			+ [UInt8](repeating: 9, count: 32) + [UInt8](repeating: 8, count: 24)
		let endpoint = [UInt8](repeating: 7, count: 16) + [4, 210]
		let inputs: [[UInt8]] = [
			header,
			[1, 0] + [UInt8](repeating: 7, count: 12) + [UInt8](repeating: 9, count: 32)
				+ [UInt8](repeating: 0, count: 32),
			[2, 0] + [UInt8](repeating: 7, count: 12) + endpoint,
			[3, 0] + Array(repeating: endpoint, count: 8).flatMap(\.self),
			header + [UInt8](repeating: 7, count: 48),
		]
		let names = ["header", "ping32", "pong", "callMeMaybe8", "packet32"]
		for kind in 0..<names.count {
			let input = inputs[kind]
			let writeChecksum = input.reduce(input.count) { $0 + Int($1) }
			precondition(discoWrite(kind: kind) == writeChecksum)
			for writing in [false, true] {
				Benchmark(
					"disco.\(names[kind]).\(writing ? "write" : "read")64",
					configuration: configuration
				) { _ in
					var total = 0
					for _ in 0..<64 {
						let selected = identity(kind)
						total += writing ? discoWrite(kind: selected) : discoRead(input.span, kind: selected)
					}
					blackHole(total)
				}
			}
		}
	}
}
