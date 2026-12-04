// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
package import Disco
package import Transport

package import struct Disco.Endpoint

/// Evidence for path discovery, not an instruction to install a route.
/// Rust associates the transaction with the probed endpoint, which can differ
/// from the reply's origin. `observedSource` is the peer's report of our address.
package struct DiscoPong: Sendable {
	package let peer: PeerID
	package let endpoint: Endpoint
	package let transport: UnderlayTransportID
	package let observedSource: Endpoint
	package let latency: Duration
	let discoveryRound: UInt64?
}
