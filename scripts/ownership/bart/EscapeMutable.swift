// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent .* escapes|lifetime dependence|overlapping accesses|borrowed and cannot be consumed
import BART

@_lifetime(&table)
func escape(
	_ table: inout Table<Int>,
	prefix: IPPrefix
) -> MutableRef<Int>? {
	var saved: MutableRef<Int>? = nil
	table.modify(prefix) { entry in
		saved = entry
		return .noop
	}
	return saved
}
