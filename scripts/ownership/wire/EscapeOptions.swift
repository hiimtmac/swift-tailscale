// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent value escapes|lifetime dependence
import Wire

@_lifetime(copy input)
func escape(_ input: Span<UInt8>) throws(IPv4HeaderError) -> Span<UInt8> {
	var bytes = InlineArray<24, UInt8>(repeating: 0)
	bytes[0] = 0x46
	return try IPv4HeaderView(bytes.span).options
}
