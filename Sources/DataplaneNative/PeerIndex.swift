// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
import Dataplane
package import Keys
package import Transport

/// A closed choice of indexed fields, corresponding to Rust's sealed trait.
package enum PeerIndex: Sendable {
	case id(PeerID)
	case stableID(String)
	case controlID(Int64)
	case nodeKey(NodePublicKey)
	case discoKey(DiscoPublicKey)
	case name(String)
	case address(IPAddress)
}
