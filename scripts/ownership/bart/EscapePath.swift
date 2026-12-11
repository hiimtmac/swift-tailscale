// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent .* escapes|lifetime dependence|overlapping accesses|borrowed and cannot be consumed
import BART

@_lifetime(borrow table)
func escape(_ table: borrowing SimpleTable<Int>) -> Span<UInt8> {
	var saved = Span<UInt8>()
	table.root.forEachDescendant { path, _ in saved = path }
	return saved
}
