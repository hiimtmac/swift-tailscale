// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: overlapping accesses|lifetime-dependent value escapes
import Wire

func mutate(_ input: Span<UInt8>) throws(PacketBuildError) -> UInt8 {
	var header = IPv4Header(source: [1, 2, 3, 4], destination: [5, 6, 7, 8])
	try header.setOptions(input)
	let options = header.options
	try header.setOptions(Span())
	return options[0]
}
