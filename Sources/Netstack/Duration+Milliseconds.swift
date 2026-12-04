// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension Duration {
	/// Whole milliseconds, truncated toward zero and floored at zero.
	var nonnegativeWholeMilliseconds: Int64 {
		let parts = components
		return max(0, parts.seconds * 1000 + parts.attoseconds / 1_000_000_000_000_000)
	}

	/// Whole microseconds, truncated toward zero and floored at zero; wraps
	/// rather than traps past `Int64` (about 292,000 years).
	var nonnegativeWholeMicroseconds: Int64 {
		let parts = components
		return max(0, parts.seconds &* 1_000_000 &+ parts.attoseconds / 1_000_000_000_000)
	}
}
