// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Testing
import Tunnel

@testable import Netstack

@Suite("UDP buffer metadata and byte-ring integration")
struct UDPBufferTests {
	@Test("Wrap padding and failed append retain the correct source and truncation metadata")
	func wrap() {
		var buffer = UDPBuffer(byteCapacity: 16, messageCapacity: 4)
		let endpoint = UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1)
		#expect(buffer.append([UInt8](repeating: 1, count: 12).span, endpoint: endpoint) == true)
		for port in 2...4 {
			#expect(
				buffer.append(
					[UInt8(port)].span,
					endpoint: .init(address: endpoint.address, port: UInt16(port))
				)
					== true
			)
		}
		guard let first = buffer.take() else {
			Issue.record("Missing message")
			return
		}
		#expect(first.remote == endpoint)
		#expect(first.payload.count == 12)
		#expect(buffer.append([UInt8](repeating: 9, count: 5).span, endpoint: endpoint) == false)
		for port in 2...4 {
			guard let message = buffer.take() else {
				Issue.record("Missing message")
				return
			}
			#expect(message.remote.port == UInt16(port))
			#expect(message.payload.udpBytes() == [UInt8(port)])
		}
		if buffer.take() != nil { Issue.record("Padding exposed as a datagram") }
		#expect(buffer.append([UInt8](repeating: 42, count: 16).span, endpoint: endpoint) == true)
		guard let truncated = buffer.take(maximumLength: 4) else {
			Issue.record("Missing message")
			return
		}
		#expect(truncated.remote == endpoint)
		#expect(truncated.truncatedLength == 16)
		#expect(truncated.payload.udpBytes() == [42, 42, 42, 42])
	}
}
