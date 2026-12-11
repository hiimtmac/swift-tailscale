// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum ChecksumError: Error, Equatable, Sendable {
	case payloadTooLong(actual: UInt64, maxAllowed: UInt64, layer: ChecksumLayer)
}
