// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package struct ControlLifecycleUpdate: Sendable {
	package let response: MapResponse
	package let snapshot: NetmapSnapshot
	/// The first complete map of each connection replaces downstream state,
	/// including an empty peer set. Later updates retain normal Go merge rules.
	package let replacesPrevious: Bool

	/// The same update carrying `snapshot`, for a consumer that must see a
	/// different view of the merged map.
	package func replacing(snapshot: NetmapSnapshot) -> Self {
		Self(response: response, snapshot: snapshot, replacesPrevious: replacesPrevious)
	}
}
