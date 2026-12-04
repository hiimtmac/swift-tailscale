// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent value escapes|lifetime dependence
import Wire

@_lifetime(copy input)
func escape(_ input: Span<UInt8>) throws(IPv4HeaderError) -> IPv4HeaderView {
	var bytes = InlineArray<20, UInt8>(repeating: 0)
	bytes[0] = 0x45
	return try IPv4HeaderView(bytes.span)
}
