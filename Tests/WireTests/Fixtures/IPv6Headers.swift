// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// IPv6 header inputs for the etherparse 0.19.0 Ipv6HeaderSlice test port.
// Upstream: Julian Schmid.
// Deterministic property cases cover the ipv6_any() field domains.

struct IPv6HeaderCase: Sendable {
	let trafficClass: UInt8
	let flowLabel: UInt32
	let payloadLength: UInt16
	let nextHeader: UInt8
	let hopLimit: UInt8
	let source: InlineArray<16, UInt8>
	let destination: InlineArray<16, UInt8>

	var bytes: [UInt8] {
		var result: [UInt8] = [
			0x60 | trafficClass >> 4,
			trafficClass << 4 | UInt8(flowLabel >> 16),
			UInt8(truncatingIfNeeded: flowLabel >> 8), UInt8(truncatingIfNeeded: flowLabel),
			UInt8(payloadLength >> 8), UInt8(truncatingIfNeeded: payloadLength),
			nextHeader, hopLimit,
		]
		for i in 0..<16 { result.append(source[i]) }
		for i in 0..<16 { result.append(destination[i]) }
		return result
	}
}

let ipv6HeaderCases: [IPv6HeaderCase] = (0..<256).map { i in
	let labels: [UInt32] = [0, 1, 0xffff, 0x10000, 0xfffff, UInt32(i * 4111) & 0xfffff]
	let lengths: [UInt16] = [0, 1, 40, 1280, 65_535]
	return IPv6HeaderCase(
		trafficClass: UInt8(i),
		flowLabel: labels[i % labels.count],
		payloadLength: lengths[i % lengths.count],
		nextHeader: UInt8(i),
		hopLimit: UInt8(255 - i),
		source: InlineArray { UInt8(truncatingIfNeeded: i + $0 * 31) },
		destination: InlineArray { UInt8(truncatingIfNeeded: 255 - i - $0 * 17) }
	)
}
