// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
package import Disco

package enum DiscoExchangeError: Error, Equatable {
	case unavailable
	case unknownPeer
	case wrongPeer
	case wire(WireError)
	case crypto(CryptoError)
}
