// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// IPv4 header inputs for the etherparse 0.19.0 Ipv4HeaderSlice test port.
// Upstream: Julian Schmid.
// Deterministic property cases cover the ipv4_any() field domains.

struct IPv4HeaderCase: Sendable {
	let ihl: UInt8
	let dscp: UInt8
	let ecn: UInt8
	let totalLength: UInt16
	let identification: UInt16
	let dontFragment: Bool
	let moreFragments: Bool
	let fragmentOffset: UInt16
	let timeToLive: UInt8
	let protocolNumber: UInt8
	let checksum: UInt16
	let source: InlineArray<4, UInt8>
	let destination: InlineArray<4, UInt8>
	let options: [UInt8]

	var bytes: [UInt8] {
		let flags = fragmentOffset | (dontFragment ? 0x4000 : 0) | (moreFragments ? 0x2000 : 0)
		return [
			0x40 | ihl, dscp << 2 | ecn,
			UInt8(totalLength >> 8), UInt8(truncatingIfNeeded: totalLength),
			UInt8(identification >> 8), UInt8(truncatingIfNeeded: identification),
			UInt8(flags >> 8), UInt8(truncatingIfNeeded: flags), timeToLive, protocolNumber,
			UInt8(checksum >> 8), UInt8(truncatingIfNeeded: checksum),
			source[0], source[1], source[2], source[3],
			destination[0], destination[1], destination[2], destination[3],
		] + options
	}
}

let ipv4HeaderCases: [IPv4HeaderCase] = (0..<256).map { i in
	let ihl = 5 + i % 11
	let lengths = [0, ihl * 4 - 1, ihl * 4, ihl * 4 + 100, 65_535]
	return IPv4HeaderCase(
		ihl: UInt8(ihl),
		dscp: UInt8(i % 64),
		ecn: UInt8(i % 4),
		totalLength: UInt16(lengths[i % lengths.count]),
		identification: UInt16(i * 257),
		dontFragment: i & 1 != 0,
		moreFragments: i & 2 != 0,
		fragmentOffset: UInt16((i * 131) & 0x1fff),
		timeToLive: UInt8(255 - i),
		protocolNumber: UInt8(i),
		checksum: UInt16(65_535 - i * 257),
		source: InlineArray { UInt8(truncatingIfNeeded: i + $0 * 31) },
		destination: InlineArray { UInt8(truncatingIfNeeded: 255 - i - $0 * 17) },
		options: (0..<((ihl - 5) * 4)).map { UInt8(truncatingIfNeeded: i + $0 * 7) }
	)
}
