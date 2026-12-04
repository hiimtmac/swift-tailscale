// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// The UDP flows this node sent most recently, so that their replies need no grant (DP4).
///
/// Go's filter keeps the reversed tuple of every outbound UDP packet in a 512-entry
/// least-recently-used cache and admits an inbound packet whose tuple is present.
/// Recording a flow or admitting a reply on it makes the flow the newest; a new flow
/// beyond the capacity evicts the oldest. Only outbound packets add flows, so a peer
/// cannot fill the table.
package struct ReplyFlows: ~Copyable, Sendable {
	/// A reply's addresses and ports: the outbound packet's, reversed.
	package struct Flow: Hashable, Sendable {
		package var source: IPAddress
		package var sourcePort: UInt16
		package var destination: IPAddress
		package var destinationPort: UInt16

		package init(source: IPAddress, sourcePort: UInt16, destination: IPAddress, destinationPort: UInt16) {
			self.source = source
			self.sourcePort = sourcePort
			self.destination = destination
			self.destinationPort = destinationPort
		}

		/// The flow of packets answering this one.
		package var reversed: Self {
			Self(source: destination, sourcePort: destinationPort, destination: source, destinationPort: sourcePort)
		}
	}

	/// Go's `lruMax`.
	package static let defaultCapacity = 512

	private struct Entry: Sendable {
		var flow: Flow
		var newer: Int
		var older: Int
	}

	package let capacity: Int
	private var slots: [Flow: Int] = [:]
	// A doubly linked recency list threaded through array indices; -1 ends it.
	private var entries: [Entry] = []
	private var newest = -1
	private var oldest = -1

	package init(capacity: Int = defaultCapacity) {
		precondition(capacity > 0, "A flow table needs room for one flow")
		self.capacity = capacity
	}

	package var count: Int { slots.count }

	/// Records that this node sent a packet whose reply is `flow`.
	package mutating func record(_ flow: Flow) {
		// A transfer repeats one flow; comparing with the newest avoids hashing it.
		if newest >= 0, entries[newest].flow == flow { return }
		if let index = slots[flow] {
			promote(index)
			return
		}
		let index: Int
		if entries.count < capacity {
			// Storage grows with use, so a node that sends little or no UDP keeps it small.
			index = entries.count
			entries.append(Entry(flow: flow, newer: -1, older: -1))
		} else {
			index = oldest
			unlink(index)
			slots.removeValue(forKey: entries[index].flow)
			entries[index].flow = flow
		}
		slots[flow] = index
		link(index)
	}

	/// Whether `flow` answers a recorded flow; a hit makes that flow the newest, as Go's `Get`.
	package mutating func admits(_ flow: Flow) -> Bool {
		if newest >= 0, entries[newest].flow == flow { return true }
		guard let index = slots[flow] else { return false }
		promote(index)
		return true
	}

	private mutating func promote(_ index: Int) {
		guard index != newest else { return }
		unlink(index)
		link(index)
	}

	private mutating func link(_ index: Int) {
		entries[index].newer = -1
		entries[index].older = newest
		if newest >= 0 { entries[newest].newer = index } else { oldest = index }
		newest = index
	}

	private mutating func unlink(_ index: Int) {
		let (newer, older) = (entries[index].newer, entries[index].older)
		if newer >= 0 { entries[newer].older = older } else { newest = older }
		if older >= 0 { entries[older].newer = newer } else { oldest = newer }
	}
}
