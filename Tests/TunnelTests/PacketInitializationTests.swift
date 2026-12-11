// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Tunnel

@Suite("Tunnel packet initialization")
struct PacketInitializationTests {
	@Test("The initializer sees only the payload, with framing preserved", arguments: [0, 1, 31, 1232, 65535])
	func payload(_ count: Int) throws {
		var packet = Packet(count: count) { output in
			#expect(output.count == 0)
			#expect(output.freeCapacity == count)
			for index in 0..<count { output.append(UInt8(truncatingIfNeeded: index)) }
		}
		expectTunnel(packet.count == count)
		do {
			let bytes = packet.bytes
			for index in 0..<count { #expect(bytes[index] == UInt8(truncatingIfNeeded: index)) }
		}
		// Fresh sessions use the same deterministic key and nonce. Identical wire
		// bytes prove the new owner retains the normal header/tag framing room.
		let bytes = (0..<count).map { UInt8(truncatingIfNeeded: $0) }
		var copied = Packet(bytes.span)
		var first = Session(clock: SuspendingClock())
		first.activate(BidiSession.transportSender())
		var second = Session(clock: SuspendingClock())
		second.activate(BidiSession.transportSender())
		try packet.encrypt(using: &first)
		try copied.encrypt(using: &second)
		expectTunnel(tunnelArray(packet.bytes) == tunnelArray(copied.bytes))
	}

	@Test("A throwing initializer propagates its typed error after partial initialization")
	func partialFailure() {
		enum Failure: Error { case stopped }
		do throws(Failure) {
			_ = try Packet(count: 64) { output throws(Failure) in
				output.append(repeating: 42, count: 17)
				throw .stopped
			}
			Issue.record("Initialization unexpectedly succeeded")
		} catch {
			#expect(error == .stopped)
		}
	}

	#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android)
		@Test(
			"An incomplete payload is rejected before publishing its range",
			.disabled("Exit tests are unavailable on this platform")
		)
		func incomplete() {}
	#else
		@Test("An incomplete payload is rejected before publishing its range")
		func incomplete() async {
			await #expect(processExitsWith: .failure) {
				_ = Packet(count: 4) { output in output.append(42) }
			}
		}
	#endif
}
