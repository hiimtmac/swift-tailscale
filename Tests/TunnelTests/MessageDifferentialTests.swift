// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Tunnel

@Suite("WireGuard messages vs pinned Rust reference")
struct MessageDifferentialTests {
	@Test("Acceptance, every decoded field, and re-encoding")
	func referenceCases() throws {
		var count = 0
		for line in messageReferenceCases.split(separator: "\n") {
			let columns = line.split(separator: "|", omittingEmptySubsequences: false)
			let hex = Array(columns[0].utf8)
			let bytes = stride(from: 0, to: hex.count, by: 2).map {
				nibble(hex[$0]) << 4 | nibble(hex[$0 + 1])
			}
			count += 1
			if columns[1] == "-" {
				#expect(throws: MessageError.self) { try Message(bytes.span) }
				continue
			}
			let expected = columns[1].split(separator: ",").map { UInt64($0)! }
			let message = try Message(bytes.span)
			var actual = [UInt64(message.messageType.rawValue)]
			switch message {
			case .handshakeInitiation(let v):
				actual += [UInt64(v.senderID.rawValue), 0, 0]
				append(v.reserved.span, to: &actual)
				append(v.noise.span, to: &actual)
				append(v.mac1.span, to: &actual)
				append(v.mac2.span, to: &actual)
				#expect(message.receiverID == nil)
			case .handshakeResponse(let v):
				actual += [UInt64(v.senderID.rawValue), UInt64(v.receiverID.rawValue), 0]
				append(v.reserved.span, to: &actual)
				append(v.noise.span, to: &actual)
				append(v.mac1.span, to: &actual)
				append(v.mac2.span, to: &actual)
				#expect(message.receiverID == v.receiverID)
			case .cookieReply(let v):
				actual += [0, UInt64(v.receiverID.rawValue), 0]
				append(v.reserved.span, to: &actual)
				append(v.nonce.span, to: &actual)
				append(v.cookieSealed.span, to: &actual)
				#expect(message.receiverID == v.receiverID)
			case .transportDataHeader(let v):
				actual += [0, UInt64(v.receiverID.rawValue), v.nonce]
				append(v.reserved.span, to: &actual)
				#expect(message.receiverID == v.receiverID)
			case .hybridHandshakeInitiation, .hybridHandshakeResponse:
				Issue.record("tailscale-rs accepts no hybrid-size message (row \(count))")
			}
			#expect(actual == expected, "Reference row \(count)")
			try withTemporaryAllocation(of: UInt8.self, capacity: 148) { output in
				try message.write(to: &output)
				expectBytes(output.span, bytes.span.extracting(..<message.encodedSize))
			}
		}
		#expect(count == 2632)
	}

	private func nibble(_ byte: UInt8) -> UInt8 {
		byte <= 57 ? byte - 48 : byte - 87
	}

	private func append(
		_ bytes: Span<UInt8>,
		to values: inout [UInt64]
	) {
		for i in bytes.indices { values.append(UInt64(bytes[i])) }
	}
}
