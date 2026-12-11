// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent value escapes|lifetime dependence
import Wire

@_lifetime(copy input)
func escape(_ input: Span<UInt8>) throws(PacketBuildError) -> Span<UInt8> {
	var header = TCPHeader(sourcePort: 1, destinationPort: 2)
	try header.setOptions(input)
	return header.options
}
