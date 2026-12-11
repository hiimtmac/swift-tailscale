// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Darwin's fixed ABI layouts, read as bytes rather than casting a C structure.
/// Header lengths include the leading message length/version/type fields.
struct BSDMessageHeader: Sendable {
	let length: Int
	let type: UInt8
	let index: UInt16
	let flags: UInt32
	let addressFlags: UInt32
	let mtu: UInt32?
	let metric: UInt32?

	init(_ bytes: Span<UInt8>) throws(NetworkMonitorError) {
		guard bytes.count >= 4 else { throw .malformedMessage }
		type = bytes[3]
		let isRoute: Bool
		// Darwin headers: rt_msghdr 92, ifa_msghdr 20, if_msghdr 112, ifma_msghdr 16, if_msghdr2 160 bytes.
		switch type {
		case 1...8, 11, 20:
			length = 92
			isRoute = true
		case 12, 13, 19:
			length = 20
			isRoute = false
		case 14:
			length = 112
			isRoute = false
		case 15, 16:
			length = 16
			isRoute = false
		case 18:
			length = 160
			isRoute = false
		default: throw .malformedMessage
		}
		guard bytes.count >= length else { throw .malformedMessage }
		index = bytes.bytes.load(fromByteOffset: isRoute ? 4 : 12, as: UInt16.self)
		flags = bytes.bytes.load(fromByteOffset: 8, as: UInt32.self)
		addressFlags = bytes.bytes.load(fromByteOffset: isRoute ? 12 : 4, as: UInt32.self)
		if type == 14 || type == 18 {
			let dataOffset = type == 14 ? 16 : 32
			mtu = bytes.bytes.load(fromByteOffset: dataOffset + 8, as: UInt32.self)
			metric = bytes.bytes.load(fromByteOffset: dataOffset + 12, as: UInt32.self)
		} else {
			mtu = nil
			metric = nil
		}
	}
}
