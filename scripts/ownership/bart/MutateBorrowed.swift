// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent .* escapes|lifetime dependence|overlapping accesses|borrowed and cannot be consumed
import BART

func mutate(
	_ table: inout Table<Int>,
	address: IPAddress
) {
	table.forEachMatch(address) { _ in table.clear() }
}
