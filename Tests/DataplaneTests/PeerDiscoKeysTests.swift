// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Testing

@testable import DataplaneNative

// Go v1.106 wgengine/magicsock endpoint_test.go: TestUpdateDiscoKey,
// TestUpdateTSMPDiscoKey and TestSawDiscoKey (DX6). Nil stands for Go's zero
// key and for a nil endpointDisco. TestSawDiscoKey's CAS-retry case has no
// counterpart: PeerRuntime's actor serializes every update.
@Suite("Peer disco keys from control and TSMP")
struct PeerDiscoKeysTests {
	static let dk1 = DiscoPublicKey(bytes: InlineArray(repeating: 1))
	static let dk2 = DiscoPublicKey(bytes: InlineArray(repeating: 2))
	static let dk3 = DiscoPublicKey(bytes: InlineArray(repeating: 3))

	struct Case: Sendable, CustomTestStringConvertible {
		let name: String
		let initial: PeerDiscoKeys
		let key: DiscoPublicKey?
		let changed: Bool
		let active: DiscoPublicKey?
		var tsmpActive = false
		var tsmp: DiscoPublicKey?
		var testDescription: String { name }
	}

	static let controlCases: [Case] = [
		Case(name: "first-key-set", initial: PeerDiscoKeys(), key: dk1, changed: true, active: dk1),
		Case(
			name: "same-control-key-no-change",
			initial: PeerDiscoKeys(control: dk1),
			key: dk1,
			changed: false,
			active: dk1
		),
		Case(
			name: "control-key-rotates-while-control-active",
			initial: PeerDiscoKeys(control: dk1),
			key: dk2,
			changed: true,
			active: dk2
		),
		Case(
			name: "control-key-rotates-while-tsmp-active",
			initial: PeerDiscoKeys(control: dk1, tsmp: dk2, tsmpActive: true),
			key: dk3,
			changed: true,
			active: dk2,
			tsmpActive: true,
			tsmp: dk2
		),
		Case(
			name: "control-key-matches-active-tsmp-key",
			initial: PeerDiscoKeys(control: dk1, tsmp: dk2, tsmpActive: true),
			key: dk2,
			changed: true,
			active: dk2,
			tsmpActive: true,
			tsmp: dk2
		),
		Case(
			name: "equal-control-and-tsmp-key-rotates",
			initial: PeerDiscoKeys(control: dk1, tsmp: dk1, tsmpActive: true),
			key: dk2,
			changed: true,
			active: dk2,
			tsmp: dk1
		),
		Case(
			name: "control-key-cleared-tsmp-present",
			initial: PeerDiscoKeys(control: dk1, tsmp: dk2),
			key: nil,
			changed: true,
			active: dk2,
			tsmpActive: true,
			tsmp: dk2
		),
		Case(
			name: "control-key-cleared-no-tsmp",
			initial: PeerDiscoKeys(control: dk1),
			key: nil,
			changed: true,
			active: nil
		),
	]

	@Test("TestUpdateDiscoKey", arguments: controlCases)
	func updateControl(_ test: Case) {
		var keys = test.initial
		#expect(keys.updateControl(test.key) == test.changed)
		#expect(keys.active == test.active)
		#expect(keys.tsmpActive == test.tsmpActive)
		#expect(keys.tsmp == test.tsmp)
	}

	static let tsmpCases: [Case] = [
		Case(name: "first-tsmp-key-set", initial: PeerDiscoKeys(), key: dk1, changed: true, active: dk1),
		Case(
			name: "same-tsmp-key-no-change",
			initial: PeerDiscoKeys(tsmp: dk1, tsmpActive: true),
			key: dk1,
			changed: false,
			active: dk1
		),
		Case(
			name: "tsmp-key-rotates-while-tsmp-active",
			initial: PeerDiscoKeys(tsmp: dk1, tsmpActive: true),
			key: dk2,
			changed: true,
			active: dk2
		),
		Case(
			name: "tsmp-key-set-while-tsmp-active",
			initial: PeerDiscoKeys(control: dk1, tsmp: dk2, tsmpActive: true),
			key: dk3,
			changed: true,
			active: dk3
		),
		Case(
			name: "tsmp-key-cleared-control-present",
			initial: PeerDiscoKeys(control: dk1, tsmp: dk2, tsmpActive: true),
			key: nil,
			changed: true,
			active: dk1
		),
		Case(
			name: "tsmp-key-cleared-no-control",
			initial: PeerDiscoKeys(tsmp: dk2, tsmpActive: true),
			key: nil,
			changed: true,
			active: nil
		),
	]

	@Test("TestUpdateTSMPDiscoKey", arguments: tsmpCases)
	func updateTSMP(_ test: Case) {
		var keys = test.initial
		#expect(keys.updateTSMP(test.key) == test.changed)
		#expect(keys.active == test.active)
	}

	struct SawCase: Sendable, CustomTestStringConvertible {
		let name: String
		let initial: PeerDiscoKeys
		let seen: DiscoPublicKey
		let known: Bool
		let tsmpActive: Bool
		let switched: Bool
		var testDescription: String { name }
	}

	static let sawCases: [SawCase] = [
		SawCase(
			name: "nil-disco",
			initial: PeerDiscoKeys(),
			seen: dk1,
			known: false,
			tsmpActive: false,
			switched: false
		),
		SawCase(
			name: "active-control-key-seen",
			initial: PeerDiscoKeys(control: dk1, tsmp: dk2),
			seen: dk1,
			known: true,
			tsmpActive: false,
			switched: false
		),
		SawCase(
			name: "active-tsmp-key-seen",
			initial: PeerDiscoKeys(control: dk1, tsmp: dk2, tsmpActive: true),
			seen: dk2,
			known: true,
			tsmpActive: true,
			switched: false
		),
		SawCase(
			name: "inactive-tsmp-key-seen-swaps-to-tsmp-active",
			initial: PeerDiscoKeys(control: dk1, tsmp: dk2),
			seen: dk2,
			known: true,
			tsmpActive: true,
			switched: true
		),
		SawCase(
			name: "inactive-control-key-seen-swaps-to-control-active",
			initial: PeerDiscoKeys(control: dk1, tsmp: dk2, tsmpActive: true),
			seen: dk1,
			known: true,
			tsmpActive: false,
			switched: true
		),
		SawCase(
			name: "unknown-key",
			initial: PeerDiscoKeys(control: dk1, tsmp: dk2),
			seen: dk3,
			known: false,
			tsmpActive: false,
			switched: false
		),
		SawCase(
			name: "only-control-key-seen",
			initial: PeerDiscoKeys(control: dk1),
			seen: dk1,
			known: true,
			tsmpActive: false,
			switched: false
		),
		SawCase(
			name: "only-tsmp-key-seen",
			initial: PeerDiscoKeys(tsmp: dk2, tsmpActive: true),
			seen: dk2,
			known: true,
			tsmpActive: true,
			switched: false
		),
	]

	@Test("TestSawDiscoKey", arguments: sawCases)
	func saw(_ test: SawCase) {
		var keys = test.initial
		let result = keys.saw(test.seen)
		#expect(result.known == test.known)
		#expect(result.switched == test.switched)
		#expect(keys.tsmpActive == test.tsmpActive)
	}
}
