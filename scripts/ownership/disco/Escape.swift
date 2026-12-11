// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: lifetime-dependent value escapes|lifetime dependence
import Disco

@_lifetime(copy input)
func invalid(_ input: Span<UInt8>) throws(WireError) -> Ping {
	var local = InlineArray<46, UInt8>(repeating: 0)
	local[0] = 1
	return try Plaintext(local.span).ping()
}
