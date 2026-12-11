// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: noncopyable|cannot be copied|Copyable

import Store

func duplicate(_ transaction: borrowing StoreTransaction<ProbeSchema>) {
	let duplicate = copy transaction
	_ = duplicate
}
