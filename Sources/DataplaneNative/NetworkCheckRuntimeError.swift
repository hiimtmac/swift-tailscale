// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
package enum NetworkCheckRuntimeError: Error, Equatable {
	case alreadyStarted
	case cancelled
}
