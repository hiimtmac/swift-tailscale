// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

func valid(
	_ input: Span<UInt8>,
	output: inout MutableSpan<UInt8>
) throws(HKDFError) {
	var mac = HMACBlake2s256(key: input)
	mac.update(input)
	let code = mac.finalize()
	let kdf = HKDFBlake2s256(inputKeyMaterial: code.span)
	try kdf.expand(into: &output)
	try kdf.expand(into: &output)
}
