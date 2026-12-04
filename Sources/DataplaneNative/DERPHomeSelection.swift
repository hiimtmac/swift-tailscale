// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
import Transport
package import TransportNative

/// The home-region input to relay management. Relay-region management owns connection policy (<doc:RelayRegions>).
/// A scoped subscription immediately sees the current value and releases its
/// registration on return/cancellation. Empty measurements retain the old home.
package actor DERPHomeSelection {
	package private(set) var homeRegion: Int?
	private var nextID: UInt64 = 0
	private var observers: [UInt64: AsyncStream<Int?>.Continuation] = [:]

	package init() {}

	package func apply(_ measurement: [RegionLatency]) {
		guard let id = measurement.first?.id, id != homeRegion else { return }
		homeRegion = id
		for observer in observers.values { observer.yield(id) }
	}

	package func observe(_ body: @Sendable (AsyncStream<Int?>) async -> Void) async {
		guard !Task.isCancelled else { return }
		let id = nextID
		nextID += 1
		let (stream, continuation) = AsyncStream<Int?>.makeStream(bufferingPolicy: .bufferingNewest(1))
		observers[id] = continuation
		continuation.yield(homeRegion)
		defer { observers.removeValue(forKey: id)?.finish() }
		await body(stream)
	}
}
