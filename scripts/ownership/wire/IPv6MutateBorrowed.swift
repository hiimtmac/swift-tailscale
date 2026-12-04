// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: overlapping accesses|lifetime-dependent value escapes
import Wire

func mutate() throws(IPv6HeaderError) -> UInt8 {
	var bytes = InlineArray<40, UInt8>(repeating: 0)
	bytes[0] = 0x60
	let view = try IPv6HeaderView(bytes.span)
	bytes[6] = 17
	return view.nextHeader
}
