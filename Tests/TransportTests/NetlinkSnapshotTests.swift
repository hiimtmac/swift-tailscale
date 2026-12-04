// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Testing
@testable import TransportNative

@testable import Transport

@Suite("Linux initial dump consistency")
struct NetlinkSnapshotTests {
	@Test("Changes during dump replay after the initial state, without stale addresses")
	func concurrentDeletion() throws {
		let id = InterfaceID(source: .linux, index: 7)
		let address = InterfaceAddress(.v4([10, 0, 0, 2]), prefixLength: 24)
		var initial = NetlinkSnapshot()
		try initial.ingest(
			.event(.interfaceUpsert(NetworkInterface(id: id, name: "test", up: true)), sequence: 1)
		)
		try initial.ingest(.event(.addressRemoved(id, address), sequence: 0))
		#expect(initial.takeSnapshot() == nil)
		#expect(try initial.ingest(.done(sequence: 1, interrupted: false)) == 1)
		try initial.ingest(.event(.addressUpsert(id, address), sequence: 2))
		#expect(initial.takeSnapshot() == nil)
		#expect(try initial.ingest(.done(sequence: 2, interrupted: false)) == 2)
		#expect(try initial.ingest(.done(sequence: 3, interrupted: false)) == nil)
		let readyValue = initial.takeSnapshot()
		let ready = try #require(readyValue)
		#expect(ready.endpointCandidates.isEmpty)
		#expect(initial.takeSnapshot() == nil)
	}

	@Test("Interrupted and foreign-sequence dumps cannot publish a complete state")
	func interrupted() throws {
		var initial = NetlinkSnapshot()
		#expect(try initial.ingest(.done(sequence: 9, interrupted: false)) == nil)
		#expect(throws: NetworkMonitorError.interruptedDump) {
			try initial.ingest(.done(sequence: 1, interrupted: true))
		}
		#expect(initial.takeSnapshot() == nil)
	}

	@Test("A restarted dump ignores replies to the abandoned dump")
	func restart() throws {
		let id = InterfaceID(source: .linux, index: 7)
		var snapshot = NetlinkSnapshot()
		try snapshot.ingest(.event(.interfaceUpsert(NetworkInterface(id: id, name: "stale", up: true)), sequence: 1))
		snapshot.restart()
		let first = snapshot.sequence(forKind: 0)
		#expect(first != 1)
		// Late replies to the abandoned dump carry the old sequences.
		#expect(try snapshot.ingest(.done(sequence: 1, interrupted: false)) == nil)
		try snapshot.ingest(
			.event(.interfaceUpsert(NetworkInterface(id: id, name: "fresh", up: true)), sequence: first)
		)
		#expect(try snapshot.ingest(.done(sequence: first, interrupted: false)) == 1)
		#expect(try snapshot.ingest(.done(sequence: snapshot.sequence(forKind: 1), interrupted: false)) == 2)
		#expect(try snapshot.ingest(.done(sequence: snapshot.sequence(forKind: 2), interrupted: false)) == nil)
		let taken = snapshot.takeSnapshot()
		let state = try #require(taken)
		#expect(
			state
				== {
					var expected = NetworkState()
					_ = expected.apply(.interfaceUpsert(NetworkInterface(id: id, name: "fresh", up: true)))
					return expected
				}()
		)
	}
}
