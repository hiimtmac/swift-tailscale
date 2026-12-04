// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

/// A peer's disco keys (DX6), as Go v1.106's magicsock `endpointDisco` keeps
/// them: the key control reports, the key the peer last advertised over TSMP,
/// and which of the two is active for sealing and opening disco messages.
/// Each update reports whether the stored keys changed; Go then resets the
/// peer's path trust when the active key moved.
package struct PeerDiscoKeys: Sendable, Equatable {
	package private(set) var control: DiscoPublicKey?
	package private(set) var tsmp: DiscoPublicKey?
	package private(set) var tsmpActive = false

	package init(
		control: DiscoPublicKey? = nil,
		tsmp: DiscoPublicKey? = nil,
		tsmpActive: Bool = false
	) {
		self.control = control
		self.tsmp = tsmp
		self.tsmpActive = tsmpActive
	}

	/// Go's `endpointDisco.key`.
	package var active: DiscoPublicKey? { tsmpActive ? tsmp : control }

	/// Both keys, for indexing received disco messages.
	package var known: [DiscoPublicKey] {
		var keys: [DiscoPublicKey] = []
		if let control { keys.append(control) }
		if let tsmp, tsmp != control { keys.append(tsmp) }
		return keys
	}

	/// Go's `updateDiscoKey`: control reported `key` (nil for none).
	@discardableResult
	package mutating func updateControl(_ key: DiscoPublicKey?) -> Bool {
		if isEmpty, key == nil { return false }
		if control == key, !tsmpActive, key != nil { return false }
		if key == nil {
			// Control removed its key; send with the TSMP key if there is one.
			tsmpActive = true
		} else if tsmpActive, control == tsmp, key != control {
			// The peer restarted: the active TSMP key is the retired control key.
			tsmpActive = false
		}
		control = key
		normalize()
		return true
	}

	/// Go's `updateTSMPDiscoKey`: the peer advertised `key` (nil for zero).
	@discardableResult
	package mutating func updateTSMP(_ key: DiscoPublicKey?) -> Bool {
		if isEmpty, key == nil { return false }
		if tsmp == key, tsmpActive, key != nil { return false }
		// A zero key clears the TSMP key and returns to the control key. The
		// receive path never applies one; this keeps Go's state transitions.
		tsmp = key
		tsmpActive = key != nil
		normalize()
		return true
	}

	/// Go's `checkAndUpdateDiscoKey`, after an authenticated disco message from
	/// `key`: whether `key` is one of the peer's keys, and whether it became
	/// the active one.
	package mutating func saw(_ key: DiscoPublicKey) -> (known: Bool, switched: Bool) {
		if active == key { return (true, false) }
		let inactive = tsmpActive ? control : tsmp
		guard inactive == key else { return (false, false) }
		tsmpActive.toggle()
		return (true, true)
	}

	private var isEmpty: Bool { control == nil && tsmp == nil }

	/// Go stores no state once both keys are gone.
	private mutating func normalize() {
		if isEmpty { tsmpActive = false }
	}
}
