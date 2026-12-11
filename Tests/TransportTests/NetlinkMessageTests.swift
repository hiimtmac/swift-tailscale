// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Linux rtnetlink ABI vectors; semantic expectations match ts_netmon::linux at b44db0da2dc2.
import BART
import Testing
@testable import TransportNative

@testable import Transport

@Suite("ts_netmon::linux — message replay")
struct NetlinkMessageTests {
	@Test("Initial interface, address and default route; removals replace candidates")
	func messages() throws {
		var state = NetworkState()
		let id = InterfaceID(source: .linux, index: 7)
		for bytes in NetlinkFixtures.initial {
			for message in try NetlinkMessage.parse(bytes.span) {
				if case .event(let event, _) = message { state.apply(event) }
			}
		}
		#expect(state.interfaces[id]?.name == "eth0")
		#expect(state.interfaces[id]?.mtu == 1500)
		#expect(state.defaultIPv4 == id)
		#expect(
			state.endpointCandidates == [EndpointCandidate(interface: id, address: .v4([10, 1, 2, 3]))]
		)
		var removed = NetlinkFixtures.initial[1]
		removed[4] = 21
		for message in try NetlinkMessage.parse(removed.span) {
			if case .event(let event, _) = message { state.apply(event) }
		}
		#expect(state.endpointCandidates.isEmpty)
	}

	@Test("Netlink errors, dump interruption, and hostile lengths are visible")
	func errors() throws {
		let done = NetlinkFixtures.done
		#expect(
			try NetlinkMessage.parse(done.span) == [
				.done(sequence: 3, interrupted: false)
			]
		)
		var interrupted = NetlinkFixtures.done
		interrupted[6] = 0x10
		#expect(try NetlinkMessage.parse(interrupted.span) == [.done(sequence: 3, interrupted: true)])
		for source in NetlinkFixtures.initial {
			for length in 1..<source.count {
				let bytes = Array(source.prefix(length))
				#expect(throws: NetworkMonitorError.malformedMessage) {
					try NetlinkMessage.parse(bytes.span)
				}
			}
		}
	}

	@Test("Malformed nested attributes and prefixes fail before state mutation")
	func malformedAttributes() {
		for length in [UInt8(0), 1, 3, 200] {
			var bytes = NetlinkFixtures.initial[0]
			bytes[32] = length
			#expect(throws: NetworkMonitorError.malformedMessage) { try NetlinkMessage.parse(bytes.span) }
		}
		var invalidPrefix = NetlinkFixtures.initial[1]
		invalidPrefix[17] = 33
		#expect(throws: NetworkMonitorError.malformedMessage) {
			try NetlinkMessage.parse(invalidPrefix.span)
		}
	}

	@Test(
		"Kernel multicast can retain the initiating process sequence",
		arguments: [UInt32(1), 1_792_028_540]
	)
	func multicastSequence(sequence: UInt32) throws {
		var bytes = NetlinkFixtures.initial[1]
		bytes[6] = 0
		for i in 0..<4 { bytes[8 + i] = UInt8(truncatingIfNeeded: sequence >> (8 * i)) }
		let events = try NetlinkMessage.parse(bytes.span, isMulticast: true)
		let id = InterfaceID(source: .linux, index: 7)
		#expect(
			events == [
				.event(
					.addressUpsert(id, InterfaceAddress(.v4([10, 1, 2, 3]), prefixLength: 24)),
					sequence: 0
				)
			]
		)
		var snapshot = NetlinkSnapshot()
		try snapshot.ingest(
			.event(.interfaceUpsert(NetworkInterface(id: id, name: "test", up: true)), sequence: 1)
		)
		for event in events { try snapshot.ingest(event) }
		for sequence in [UInt32(1), 2, 3] {
			try snapshot.ingest(.done(sequence: sequence, interrupted: false))
		}
		let value = snapshot.takeSnapshot()
		#expect(value?.endpointCandidates.count == 1)
	}

	@Test("Dump interruption flags on data messages reject the snapshot")
	func interruptedData() {
		var bytes = NetlinkFixtures.initial[0]
		bytes[6] |= 0x10
		#expect(throws: NetworkMonitorError.interruptedDump) { try NetlinkMessage.parse(bytes.span) }
	}

	@Test("Dump completion requires an intact status and reports kernel errors")
	func completionStatus() throws {
		var empty = Array(NetlinkFixtures.done.prefix(16))
		empty[0] = 16
		#expect(try NetlinkMessage.parse(empty.span) == [.done(sequence: 3, interrupted: false)])
		for length in 17...19 {
			var partial = Array(NetlinkFixtures.done.prefix(length))
			partial[0] = UInt8(length)
			#expect(throws: NetworkMonitorError.malformedMessage) {
				try NetlinkMessage.parse(partial.span)
			}
		}
		for type in [UInt8(2), 3] {
			var failed = NetlinkFixtures.done
			failed[4] = type
			let code = UInt32(bitPattern: -5)
			for i in 0..<4 { failed[16 + i] = UInt8(truncatingIfNeeded: code >> (8 * i)) }
			let expected = NetworkMonitorError.systemCall(
				operation: type == 2 ? .receive : .dump,
				code: 5
			)
			#expect(throws: expected) { try NetlinkMessage.parse(failed.span) }
		}
	}
}
