// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: overlapping accesses|lifetime-dependent value escapes
import Wire

func mutate() throws(IPv4HeaderError) -> UInt8 {
	var bytes = InlineArray<20, UInt8>(repeating: 0)
	bytes[0] = 0x45
	let view = try IPv4HeaderView(bytes.span)
	bytes[9] = 17
	return view.protocolNumber
}
