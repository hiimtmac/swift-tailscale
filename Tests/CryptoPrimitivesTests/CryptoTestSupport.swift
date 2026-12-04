// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

func cryptoHex(_ bytes: Span<UInt8>) -> String {
	let digits = Array("0123456789abcdef".utf8)
	var text = ""
	for index in bytes.indices {
		let byte = bytes[index]
		text.append(Character(Unicode.Scalar(digits[Int(byte >> 4)])))
		text.append(Character(Unicode.Scalar(digits[Int(byte & 15)])))
	}
	return text
}
