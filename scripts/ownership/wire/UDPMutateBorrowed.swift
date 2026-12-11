// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: overlapping accesses|lifetime-dependent value escapes
import Wire

func mutate() throws(UDPHeaderError) -> UInt16 {
	var bytes = InlineArray<8, UInt8>(repeating: 0)
	let view = try UDPHeaderView(bytes.span)
	bytes[0] = 17
	return view.sourcePort
}
