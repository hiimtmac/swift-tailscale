// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Initial dump/event ordering follows ts_netmon::linux at tailscale-rs v0.7.1 (a2a56c41).
struct NetlinkSnapshot {
	private var state = NetworkState()
	private var initialized = false
	private var dumpKind: Int32 = 0
	private var queued: [NetworkEvent] = []
	private var changed = false
	private var generation: UInt32 = 0

	/// The request sequence for dump `kind`. A restart moves to fresh sequences, so
	/// late replies to an abandoned dump never mix into its replacement.
	func sequence(forKind kind: Int32) -> UInt32 {
		generation &* 4 &+ UInt32(kind) &+ 1
	}

	/// Discards all state after lost or inconsistent input. The caller requests
	/// dump kind 0 again; changes during that dump queue as on first start.
	mutating func restart() {
		generation &+= 1
		state = NetworkState()
		initialized = false
		dumpKind = 0
		queued.removeAll()
		changed = false
	}

	/// Returns the next dump kind to request, if the current dump just ended.
	@discardableResult
	mutating func ingest(_ message: NetlinkMessage) throws(NetworkMonitorError) -> Int32? {
		switch message {
		case .event(let event, let sequence):
			if !initialized, sequence == 0 {
				guard queued.count < 65_536 else { throw .snapshotOverflow }
				queued.append(event)
			} else if (initialized && sequence == 0) || (!initialized && sequence == self.sequence(forKind: dumpKind)) {
				let applied = state.apply(event)
				changed = applied || changed
			}
		case .done(let sequence, let interrupted):
			guard !initialized, sequence == self.sequence(forKind: dumpKind) else { return nil }
			guard !interrupted else { throw .interruptedDump }
			dumpKind += 1
			if dumpKind < 3 { return dumpKind }
			for event in queued { state.apply(event) }
			queued.removeAll()
			initialized = true
			changed = true
		}
		return nil
	}

	/// The initial dumps (or a restart's) are complete; later input is multicast only.
	var isInitialized: Bool { initialized }

	mutating func takeSnapshot() -> NetworkState? {
		guard initialized, changed else { return nil }
		changed = false
		return state
	}
}
