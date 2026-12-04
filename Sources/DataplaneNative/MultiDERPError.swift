// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
package enum MultiDERPError: Error, Equatable, Sendable {
	case alreadyStarted, cancelled, unknownTransport, stopped, timedOut, retriesExhausted, clockFailed
	case connection(String)
}

package enum DERPRegionPhase: Sendable { case dormant, connecting, connected, failed }
