// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: overlapping accesses|lifetime-dependent value escapes
import Wire

func mutate() throws(ICMPv6Error) -> UInt8 {
	var bytes = InlineArray<8, UInt8>(repeating: 0)
	let view = try ICMPv6View(bytes.span)
	bytes[0] = 17
	return view.type
}
