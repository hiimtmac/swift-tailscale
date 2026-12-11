// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent .* escapes|lifetime dependence|overlapping accesses
import Bits

@_lifetime(borrow owner)
func escape(_ owner: borrowing Array256<Int>) -> Span<Int> {
	let local = Array256<Int>([(0, 42)])
	return local.slot(at: 0)
}
