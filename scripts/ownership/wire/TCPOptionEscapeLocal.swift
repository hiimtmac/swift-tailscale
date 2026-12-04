// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent value escapes|lifetime dependence
import Wire

@_lifetime(copy input)
func escape(_ input: Span<UInt8>) -> TCPOptionsIterator {
	let bytes: InlineArray<4, UInt8> = [2, 4, 0, 1]
	return TCPOptionsIterator(bytes.span)
}
