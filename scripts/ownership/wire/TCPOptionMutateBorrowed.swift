// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: overlapping accesses|lifetime-dependent value escapes
import Wire

func mutate() throws(TCPOptionReadError) -> TCPOption? {
	var bytes: InlineArray<4, UInt8> = [2, 4, 0, 1]
	var iterator = TCPOptionsIterator(bytes.span)
	bytes[3] = 2
	return try iterator.next()
}
