// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: overlapping accesses|lifetime-dependent value escapes
import Wire

func mutate() throws(TCPHeaderError) -> UInt16 {
	var bytes = InlineArray<24, UInt8>(repeating: 0)
	bytes[12] = 0x60
	let view = try TCPHeaderView(bytes.span)
	bytes[0] = 17
	return view.sourcePort
}
