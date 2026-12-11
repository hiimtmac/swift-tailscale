// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART

extension IPAddress {
	var stackUnspecified: Bool { (0..<byteCount).allSatisfy { self[$0] == 0 } }
	var stackMulticast: Bool { isIPv4 ? self[0] & 0xf0 == 0xe0 : self[0] == 0xff }
	var stackBroadcast: Bool { isIPv4 && (0..<4).allSatisfy { self[$0] == 255 } }
	var stackUnicast: Bool { !stackUnspecified && !stackMulticast && !stackBroadcast }
	var stackLoopbackV6: Bool {
		!isIPv4 && self[15] == 1 && (0..<15).allSatisfy { self[$0] == 0 }
	}
	var stackLinkLocalV6: Bool {
		!isIPv4 && self[0] == 0xfe && self[1] == 0x80 && (2..<8).allSatisfy { self[$0] == 0 }
	}
	var stackScope: UInt8 {
		if stackMulticast {
			let scope = self[1] & 15
			switch scope {
			// RFC 4291 §2.7 multicast scopes; 255 stands for an unknown scope.
			case 1, 2, 4, 5, 8, 14: return scope
			default: return 255
			}
		}
		if stackLinkLocalV6 { return 2 }
		// fc00::/7 unique local or 2000::/3 global unicast: global scope.
		if self[0] & 0xfe == 0xfc || self[0] >> 5 == 1 { return 14 }
		return 255
	}

	func stackCommonPrefix(_ other: IPAddress) -> Int {
		for i in 0..<byteCount where self[i] != other[i] {
			return i * 8 + (self[i] ^ other[i]).leadingZeroBitCount
		}
		return byteCount * 8
	}
}
