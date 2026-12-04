// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
package enum PeerRuntimeError: Error {
	case alreadyStarted
	case stopped
	case cancelled
	case clock(any Error)
}
