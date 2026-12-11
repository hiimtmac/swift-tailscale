// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package enum ControlLifecycleError: Error, Equatable {
	case alreadyStarted
	case registration(RegistrationError)
	case cancelled
}
