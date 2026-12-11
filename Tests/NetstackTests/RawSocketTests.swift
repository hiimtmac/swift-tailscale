// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_netstack_smoltcp::netcore::socket_impl::raw receive/close regressions.
import BART
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("ts_netstack_smoltcp::netcore::socket_impl::raw")
struct RawSocketTests {
	@Test("Truncation consumes the complete packet; close invalidates the handle")
	func truncateAndClose() throws {
		var interface = StackInterface(configuration: .init())
		let handle = interface.openRaw(ipv4: true, protocolNumber: 99)
		let header = StackIPHeader(
			source: .v4([127, 0, 0, 2]),
			destination: .v4([127, 0, 0, 1]),
			protocolNumber: 99
		)
		let bytes = header.encode([1, 2, 3, 4].span)
		_ = interface.process(Packet(bytes.span), now: .zero)
		let short = try interface.receiveRaw(handle, maximumLength: 10)
		#expect(short?.count == 10)
		let next = try interface.receiveRaw(handle)
		if case .some = consume next { Issue.record("Truncated suffix was retained") }
		try interface.closeRaw(handle)
		do {
			_ = try interface.receiveRaw(handle)
			Issue.record("Closed raw handle was accepted")
		} catch {
			#expect(error == .invalidSocket)
		}
		let reopened = interface.openRaw(ipv4: true, protocolNumber: 99)
		#expect(reopened == handle)
	}

	@Test("Zero receive length and impossible send length fail before processing")
	func sizes() throws {
		var config = NetstackConfiguration()
		config.rawBufferSize = 24
		var interface = StackInterface(configuration: config)
		let handle = interface.openRaw(ipv4: true, protocolNumber: 99)
		do {
			_ = try interface.receiveRaw(handle, maximumLength: 0)
			Issue.record("Zero length was accepted")
		} catch {
			#expect(error == .zeroBuffer)
		}
		do {
			_ = try interface.transmitRaw(handle, packet: Packet([UInt8](repeating: 0, count: 25).span))
			Issue.record("Oversize packet was accepted")
		} catch {
			#expect(error == .packetTooLarge)
		}
	}
}
