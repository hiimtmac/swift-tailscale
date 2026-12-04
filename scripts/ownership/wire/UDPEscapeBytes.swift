// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent value escapes|lifetime dependence
import Wire

@_lifetime(copy input)
func escape(_ input: Span<UInt8>) throws(UDPHeaderError) -> Span<UInt8> {
	var bytes = InlineArray<8, UInt8>(repeating: 0)
	return try UDPHeaderView(bytes.span).bytes
}
