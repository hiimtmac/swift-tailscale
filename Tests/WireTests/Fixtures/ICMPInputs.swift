// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Deterministic inputs for etherparse 0.19.0 ICMP slice property-test domains.
// Source: Julian Schmid.
// Generator: Swift Tailscale contributors.

let icmpPropertyBytes: [[UInt8]] = (0..<256).map { seed in
	(0..<20).map { UInt8(truncatingIfNeeded: seed * 17 + $0 * 31) }
}
