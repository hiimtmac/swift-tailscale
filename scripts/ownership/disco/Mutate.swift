// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: overlapping accesses|lifetime-dependent value escapes
import Disco

func invalid() throws(WireError) -> Int {
	var local = InlineArray<46, UInt8>(repeating: 0)
	local[0] = 1
	let view = try Plaintext(local.span).ping()
	local[0] = 0
	return view.padding.count
}
