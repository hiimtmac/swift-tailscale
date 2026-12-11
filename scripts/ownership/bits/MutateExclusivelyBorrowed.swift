// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent .* escapes|lifetime dependence|overlapping accesses
import Bits

func mutate(_ array: inout Array256<Int>) -> Int {
	var slot = array.mutableSlot(at: 0)
	array.clear()
	slot[0] += 1
	return slot[0]
}
