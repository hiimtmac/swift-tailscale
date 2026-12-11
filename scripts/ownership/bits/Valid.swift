// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Bits

func count<T: ~Copyable>(
	_ array: borrowing Array256<T>,
	at index: UInt8
) -> Int {
	let slot = array.slot(at: index)
	return slot.count
}

func readThenMutate(_ array: inout Array256<Int>) -> Int? {
	let value: Int?
	do {
		let slot = array.slot(at: 0)
		value = slot.isEmpty ? nil : slot[0]
	}
	array.clear()
	return value
}

func editThenMutate(_ array: inout Array256<Int>) {
	do {
		var slot = array.mutableSlot(at: 0)
		if !slot.isEmpty { slot[0] += 1 }
	}
	array.clear()
}
