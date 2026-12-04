// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent .* escapes|lifetime dependence|overlapping accesses|borrowed and cannot be consumed
import BART

func steal(
	_ table: borrowing Table<UniqueBox<Int>>,
	address: IPAddress
) {
	table.forEachMatch(address) { value in
		let owner = consume value
		_ = owner.value
	}
}
