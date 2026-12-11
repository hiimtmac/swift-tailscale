// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART

func update(
	_ table: inout Table<UniqueBox<Int>>,
	prefix: IPPrefix
) -> Int {
	table.modify(prefix) { entry in
		if var entry = consume entry { entry.value.value += 1 }
		return .noop
	}
	var sum = 0
	table.forEachMatch(prefix.address) { sum += $0.value }
	let removed = table.remove(prefix)
	switch removed {
	case .some(let box): return sum + box.value
	case .none: return sum
	}
}
