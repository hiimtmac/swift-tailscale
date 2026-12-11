// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package struct ControlLifecycleUpdate: Sendable {
	package let response: MapResponse
	package let snapshot: NetmapSnapshot
	/// The first complete map of each connection replaces downstream state,
	/// including an empty peer set. Later updates retain normal Go merge rules.
	package let replacesPrevious: Bool
}
