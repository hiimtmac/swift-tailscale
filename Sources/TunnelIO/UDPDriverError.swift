// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum UDPDriverError: Error, Sendable {
	case io(String)
	case cancelled
}
