// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent value escapes|lifetime dependence
import Wire

@_lifetime(copy input)
func escape(_ input: Span<UInt8>) throws(IPv6HeaderError) -> Span<UInt8> {
	var bytes = InlineArray<40, UInt8>(repeating: 0)
	bytes[0] = 0x60
	return try IPv6HeaderView(bytes.span).bytes
}
