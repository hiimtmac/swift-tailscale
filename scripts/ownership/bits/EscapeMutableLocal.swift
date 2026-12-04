// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent .* escapes|lifetime dependence|overlapping accesses
import Bits

@_lifetime(&owner)
func escape(_ owner: inout Array256<Int>) -> MutableSpan<Int> {
	var local = Array256<Int>([(0, 42)])
	return local.mutableSlot(at: 0)
}
