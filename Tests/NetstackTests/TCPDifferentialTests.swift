// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Reference provenance: Fixtures/TCPTranscripts.swift.
import BART
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("Pinned TCP state and packet transcripts")
struct TCPDifferentialTests {
	@Test func reference() throws {
		var actionsChecked = 0
		var staleACKDivergences = 0
		var challengeDivergences = 0
		for record in TCPTranscripts.records.split(separator: "\n") {
			let f = record.split(separator: "|", omittingEmptySubsequences: false).map(String.init)
			var config = NetstackConfiguration()
			config.tcpBufferSize = Int(f[3])!
			config.mtu = Int(f[4])!
			var stack = StackInterface(configuration: config)
			let local = TCPEndpoint(address: IPAddress.udpAddress(f[1]), port: 80)
			let remote = TCPEndpoint(address: IPAddress.udpAddress(f[2]), port: 49500)
			try stack.setAddresses([local.address])
			let handle: TCPHandle
			if f[5] == "connect" {
				handle = try stack.connectTCP(from: local, to: remote)
			} else {
				// This fixture targets one dependency socket, not the wrapper's
				// persistent listener. Wrapper queue/lifecycle coverage is separate.
				stack.tcpSockets.append(
					TCPSocketSlot(
						generation: 0,
						connection:
							TCPConnection(local: local, capacity: config.tcpBufferSize, listening: true)
					)
				)
				handle = TCPHandle(index: 0, generation: 0)
			}
			var now: Duration = .zero
			let expected = f[7].split(separator: ";", omittingEmptySubsequences: false).map(String.init)
			for (index, action) in f[6].split(separator: ";").enumerated() {
				let parts = action.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
				let arg = parts.count > 1 ? String(parts[1]) : ""
				var packets: [String] = []
				var response = ""
				switch parts[0] {
				case "i":
					let output = stack.process(Packet(udpUnhex(arg).span), now: now)
					for index in 0..<output.count { packets.append(output[index].tcpPacketHex()) }
				case "p": now = .milliseconds(Int64(arg)!)
				case "s":
					do { response = try "send=\(stack.sendTCP(handle, bytes: udpUnhex(arg).span))" } catch {
						response = "invalid"
					}
				case "r":
					do {
						switch try stack.receiveTCP(handle, maximumLength: Int(arg)!) {
						case .waiting: response = "data="
						case .finished: response = "eof"
						case .data(let packet): response = "data=" + tcpHex(packet.bytes)
						}
					} catch {
						response = "invalid"
					}
				case "c": try stack.closeTCP(handle)
				case "a": stack.tcpSockets[0].connection.abort()
				case "x": try stack.setAddresses([])
				default: Issue.record("Unknown fixture action")
				}
				let output = stack.pollTCP(now: now)
				for index in 0..<output.count { packets.append(output[index].tcpPacketHex()) }
				let state = stack.tcpSockets[0].connection.state.rawValue
				let referenceState = String(state.prefix(1)).uppercased() + state.dropFirst()
				let sent = stack.tcpSockets[0].connection.transmitted.count
				let received = stack.tcpSockets[0].connection.received.buffer.count
				let actual =
					"\(referenceState),\(sent),\(received),\(response)," + packets.joined(separator: "/")
				if actual != expected[index], Self.staleACKData.contains(f[0]) {
					// N16: smoltcp drops a data segment whose ACK is older than SND.UNA;
					// Swift keeps its data (RFC 9293 §3.10.7.4). The state must still
					// match; later actions diverge by design, so stop this record.
					#expect(
						actual.prefix { $0 != "," } == expected[index].prefix { $0 != "," },
						Comment(rawValue: "\(f[0]) action \(index): \(action)")
					)
					staleACKDivergences += 1
					break
				}
				if actual != expected[index], Self.isChallengeProbe(f[0]) {
					// N17 (RFC 5961): where smoltcp ignored a SYN or an inexact in-window RST,
					// or reset the connection for it, Swift sends one challenge ACK and keeps
					// the connection. Everything else smoltcp emitted must still match.
					let fields = actual.split(separator: ",", maxSplits: 4, omittingEmptySubsequences: false)
					let reference = expected[index].split(
						separator: ",",
						maxSplits: 4,
						omittingEmptySubsequences: false
					)
					let packets = fields.last.map { $0.split(separator: "/") } ?? []
					let referencePackets = reference.last.map { $0.split(separator: "/") } ?? []
					#expect(
						packets.count == referencePackets.count + 1 && referencePackets.allSatisfy(packets.contains),
						Comment(rawValue: "\(f[0]) action \(index): \(action)")
					)
					#expect(
						fields.first == reference.first || ["Closed", "Listen"].contains(reference.first ?? ""),
						Comment(rawValue: "\(f[0]) action \(index): \(action)")
					)
					challengeDivergences += 1
					break
				}
				#expect(actual == expected[index], Comment(rawValue: "\(f[0]) action \(index): \(action)"))
				actionsChecked += 1
				if actual != expected[index] { break }
			}
		}
		#expect(actionsChecked > 5000)
		// Every listed case reaches its divergence; none passes silently.
		#expect(staleACKDivergences == Self.staleACKData.count)
		// N17: the transcripts whose SYN, SYN-ACK or RST probe smoltcp handled without
		// a challenge ACK (an exact RST, or an ACK smoltcp already sent, still matches).
		#expect(challengeDivergences == 146)
	}

	/// N17: transcripts whose probe is an RST, SYN or SYN-ACK.
	static func isChallengeProbe(_ name: String) -> Bool {
		name.hasSuffix("-flags4") || name.contains("-flags2-") || name.hasSuffix("-flags2")
			|| name.contains("-flags18-") || name.hasSuffix("-flags18")
	}

	/// Transcripts whose probe is a data segment acknowledging less than SND.UNA
	/// (in FIN_WAIT_2 and TIME_WAIT), where N16 departs from smoltcp.
	static let staleACKData: Set<String> = Set(
		["tcp4", "tcp6"].flatMap { family in
			["seq-65", "seq-1", "seq0", "seq1", "seq63", "seq64", "seq65"].map { "\(family)/fin-wait-2-\($0)-flags16" }
				+ ["seq-65", "seq-1", "seq0", "seq65"].map { "\(family)/time-wait-\($0)-flags16" }
		}
	)
}

func tcpHex(_ bytes: Span<UInt8>) -> String {
	bytes.indices.map {
		let s = String(bytes[$0], radix: 16)
		return s.count == 1 ? "0" + s : s
	}.joined()
}

extension Packet {
	func tcpPacketHex() -> String {
		tcpHex(self.bytes)
	}
}
