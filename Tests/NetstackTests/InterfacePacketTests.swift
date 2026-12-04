// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Inputs and names: smoltcp 0.14.0 interface tests.
// Expected bytes come from the selected wrapper configuration, not smoltcp defaults.
import BART
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("Netstack interface differential packets")
struct InterfacePacketTests {
	@Test(
		"Pinned reference packets",
		arguments: InterfacePackets.text.split(separator: "\n").map(String.init)
	)
	func reference(_ record: String) throws {
		let fields = record.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
		var config = NetstackConfiguration()
		config.mtu = Int(fields[1])!
		var interface = StackInterface(configuration: config)
		try interface.setAddresses(fields[2].split(separator: ",").map { address(String($0)) })
		let raw: Int?
		if fields[3] != "-" {
			let binding = fields[3].hasPrefix("tx") ? String(fields[3].dropFirst(2)) : fields[3]
			let parts = binding.split(separator: ":")
			raw = interface.openRaw(ipv4: parts[0] == "4", protocolNumber: UInt8(parts[1])!)
		} else {
			raw = nil
		}
		var received: [[UInt8]] = []
		for input in fields[4].split(separator: ",", omittingEmptySubsequences: false) {
			let bytes = unhex(String(input))
			let output: UniqueArray<Packet>
			if fields[3].hasPrefix("tx") {
				output = try interface.transmitRaw(raw!, packet: Packet(bytes.span))
			} else {
				output = interface.process(Packet(bytes.span), now: .zero)
			}
			for i in 0..<output.count { received.append(snapshot(output[i])) }
		}
		#expect(received == packets(fields[5]), Comment(rawValue: fields[0]))
		var captured: [[UInt8]] = []
		if let raw {
			while let packet = try interface.receiveRaw(raw) { captured.append(snapshot(packet)) }
		}
		#expect(captured == packets(fields[6]), Comment(rawValue: fields[0]))
	}

	private func packets(_ text: String) -> [[UInt8]] {
		text.isEmpty ? [] : text.split(separator: ",").map { unhex(String($0)) }
	}

	private func unhex(_ text: String) -> [UInt8] {
		let bytes = Array(text.utf8)
		return stride(from: 0, to: bytes.count, by: 2).map {
			UInt8(String(decoding: bytes[$0..<($0 + 2)], as: UTF8.self), radix: 16)!
		}
	}

	private func address(_ text: String) -> IPAddress {
		if text.contains(":") {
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
				InlineArray { index in
					UInt8(truncatingIfNeeded: words[index / 2] >> (index.isMultiple(of: 2) ? 8 : 0))
				}
			)
		}
		let parts = text.split(separator: ".").map { UInt8($0)! }
		return .v4(InlineArray { parts[$0] })
	}

	private func snapshot(_ packet: borrowing Packet) -> [UInt8] {
		let bytes = packet.bytes
		return bytes.indices.map { bytes[$0] }
	}
}
