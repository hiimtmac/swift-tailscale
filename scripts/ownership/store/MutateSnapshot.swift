// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: has no member 'insert'

import Store

func mutate(_ snapshot: inout StoreSnapshot<ProbeSchema>) throws(StoreError) {
	try snapshot.insert(Count.self, value: 2)
}
