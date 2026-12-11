// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: get-only|inaccessible

import Store

func reject(
	_ database: inout StoreDatabase<ProbeSchema>,
	snapshot: StoreSnapshot<ProbeSchema>
) {
	database.read = snapshot
}
