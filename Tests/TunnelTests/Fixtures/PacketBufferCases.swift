// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs b44db0da2dc2cc4becd58d1337e81267cf426e17,
// crates/utils/ts_packet/src/lib.rs.

enum PacketBufferCases {
	static let sequence: [UInt8] = [
		0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,
		0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
	]
	static let keepAlive: [UInt8] = [0x06, 0x00, 0x00, 0x00, 0x00]
	static let lower =
		"00 01 02 03 04 05 06 07   08 09 0a 0b 0c 0d 0e 0f   ................\n"
		+ "10 aa bb cc dd ee ff                                .......\n"
	static let upper =
		"00 01 02 03 04 05 06 07   08 09 0A 0B 0C 0D 0E 0F   ................\n"
		+ "10 AA BB CC DD EE FF                                .......\n"
}
