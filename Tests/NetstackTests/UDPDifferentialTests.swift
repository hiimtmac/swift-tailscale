// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Selected wrapper/dependency provenance is retained in Fixtures/UDPPackets.swift.
import BART
import Compatibility
import Testing
import Tunnel
import Wire

@testable import Netstack

@Suite("Pinned userspace UDP differential behavior")
struct UDPDifferentialTests {
	@Test(arguments: UDPPackets.text.split(separator: "\n").map(String.init))
	func reference(_ record: String) throws {
		let f = record.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
		var config = NetstackConfiguration()
		config.mtu = Int(f[1])!
		config.udpBufferSize = Int(f[3])!
		config.udpMessageCount = Int(f[4])!
		var stack = StackInterface(configuration: config)
		try stack.setAddresses(f[2].split(separator: ",").map { IPAddress.udpAddress(String($0)) })
		let handles = try f[5].split(separator: ",").map { try stack.bindUDP(UDPEndpoint.udpEndpoint(String($0))) }
		if f[9] != "-" { _ = stack.openRaw(ipv4: f[9] == "4", protocolNumber: 17) }
		var output: [[UInt8]] = []
		for text in f[6].split(separator: ",") {
			let packets = stack.process(Packet(udpUnhex(String(text)).span), now: .zero)
			for i in 0..<packets.count { output.append(packets[i].udpBytes()) }
		}
		var responses: [String] = []
		for command in f[7].split(separator: ";") {
			let fields = command.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
			do {
				let sent = try stack.sendUDP(
					handles[Int(fields[0])!],
					to: UDPEndpoint.udpEndpoint(fields[1]),
					payload: udpUnhex(fields[2]).span
				)
				responses.append(sent ? "ok" : "blocked")
			} catch {
				switch error {
				case .wrongIPVersion: responses.append("family")
				case .packetTooLarge: responses.append("large")
				case .unaddressable: responses.append("address")
				default: Issue.record(error)
				}
			}
			let packets = stack.pollUDP()
			for i in 0..<packets.count { output.append(packets[i].udpBytes()) }
		}
		#expect(responses == f[10].split(separator: ",").map(String.init), Comment(rawValue: f[0]))
		let expectedPackets = f[11].split(separator: ",").map { udpUnhex(String($0)) }
		#expect(output == expectedPackets, Comment(rawValue: f[0]))
		var captured: [UDPExpectedReceive] = []
		let maximum = Int(f[8])!
		for (i, handle) in handles.enumerated() {
			while let message = try stack.receiveUDP(handle, maximumLength: maximum == 0 ? nil : maximum) {
				captured.append(
					UDPExpectedReceive(
						index: i,
						remote: message.remote,
						truncated: message.truncatedLength ?? 0,
						bytes: message.payload.udpBytes()
					)
				)
			}
		}
		let expected = f[12].split(separator: ";").map { record in
			let fields = record.split(separator: ",", omittingEmptySubsequences: false).map(String.init)
			return UDPExpectedReceive(
				index: Int(fields[0])!,
				remote: UDPEndpoint.udpEndpoint(fields[1]),
				truncated: Int(fields[2])!,
				bytes: udpUnhex(fields[3])
			)
		}
		if f[0] == "udp6/zero-checksum" {
			// Preserve both results. smoltcp's verify_checksum returns true for zero
			// before checking the address family. Pinned Go rejects this exact packet;
			// see GoConnectivity --udp-checksum-probe and UDPSockets.md (N1).
			#expect(expected.count == 1)
			#expect(captured.isEmpty)
		} else {
			#expect(captured == expected, Comment(rawValue: f[0]))
		}
	}

	@Test("Saved UDP ingress prefixes and mutations reach bound sockets without escaping limits")
	func hostile() throws {
		var count = 0
		for record in UDPPackets.text.split(separator: "\n") {
			let f = record.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
			var stack = StackInterface(configuration: .init())
			try stack.setAddresses(f[2].split(separator: ",").map { IPAddress.udpAddress(String($0)) })
			let handles = try f[5].split(separator: ",").map {
				try stack.bindUDP(UDPEndpoint.udpEndpoint(String($0)))
			}
			for packet in f[6].split(separator: ",") {
				let original = udpUnhex(String(packet))
				for index in 0...(original.count * 2) {
					var bytes = original
					if index <= original.count {
						bytes = Array(original.prefix(index))
					} else {
						bytes[index - original.count - 1] ^= 255
						if bytes.count >= 20, bytes[0] == 0x45 {
							bytes[10] = 0
							bytes[11] = 0
							var sum = Sum16BitWords()
							sum.add(bytes.span.extracting(..<20))
							bytes[10] = UInt8(sum.onesComplement >> 8)
							bytes[11] = UInt8(truncatingIfNeeded: sum.onesComplement)
						}
					}
					let output = stack.process(Packet(bytes.span), now: .seconds(count))
					for i in 0..<output.count { #expect(output[i].count <= 1280) }
					for handle in handles {
						while let message = try stack.receiveUDP(handle) {
							#expect(message.payload.count <= 4096)
						}
					}
					count += 1
				}
			}
		}
		#expect(count > 4000)
	}
}

private struct UDPExpectedReceive: Equatable {
	let index: Int
	let remote: UDPEndpoint
	let truncated: Int
	let bytes: [UInt8]
}

func udpUnhex(_ text: String) -> [UInt8] {
	let bytes = Array(text.utf8)
	return stride(from: 0, to: bytes.count, by: 2).map {
		UInt8(String(decoding: bytes[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
	}
}

extension UDPEndpoint {
	static func udpEndpoint(_ text: String) -> UDPEndpoint {
		let separator = text.lastIndex(of: ":")!
		let address = text[..<separator].filter { $0 != "[" && $0 != "]" }
		return UDPEndpoint(
			address: IPAddress.udpAddress(address),
			port: UInt16(text[text.index(after: separator)...])!
		)
	}
}

extension IPAddress {
	static func udpAddress(_ text: String) -> IPAddress {
		if !text.contains(":") {
			let bytes = text.split(separator: ".").map { UInt8($0)! }
			return .v4(InlineArray { bytes[$0] })
		}
		let groups = text.split(separator: ":", omittingEmptySubsequences: false)
		var words: [UInt16] = []
		var expanded = false
		for group in groups {
			if !group.isEmpty {
				words.append(UInt16(group, radix: 16)!)
			} else if !expanded {
				words += repeatElement(0, count: 8 - groups.filter { !$0.isEmpty }.count)
				expanded = true
			}
		}
		return .v6(
			InlineArray { UInt8(truncatingIfNeeded: words[$0 / 2] >> ($0.isMultiple(of: 2) ? 8 : 0)) }
		)
	}
}
