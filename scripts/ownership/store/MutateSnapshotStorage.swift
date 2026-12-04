// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: get-only|inaccessible

import Store

func reject(_ snapshot: inout StoreSnapshot<ProbeSchema>) {
	snapshot.schema = ProbeSchema()
}
