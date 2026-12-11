// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control

package enum AuthResponse: Sendable, Equatable {
	case authorized
	/// Registered, but an administrator must still approve the device. The map
	/// poll continues; a later netmap marks the self node authorized.
	case machineApprovalRequired
	case interactiveAuthRequired(String)
	case keyRejected
}
