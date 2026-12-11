// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Disco

@_lifetime(copy bytes)
func ping(_ bytes: Span<UInt8>) throws(WireError) -> Ping {
	try Plaintext(bytes).ping()
}

@_lifetime(copy bytes)
func endpoints(_ bytes: Span<UInt8>) throws(WireError) -> CallMeMaybe {
	try Plaintext(bytes).callMeMaybe()
}

@_lifetime(copy bytes)
func padding(_ bytes: Span<UInt8>) throws(WireError) -> Span<UInt8> {
	try ping(bytes).padding
}

@_lifetime(copy bytes)
func ciphertext(_ bytes: Span<UInt8>) throws(WireError) -> Span<UInt8> {
	try Packet(bytes).ciphertext
}

func owned(_ bytes: Span<UInt8>) throws(WireError) -> Endpoint {
	try Plaintext(bytes).pong().source
}
