// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Exact checksum inputs from etherparse 0.19.0 tcp_header_slice::test.

struct TCPChecksumCase: Sendable {
	let header: TCPHeaderCase
	let payload: [UInt8]
	let source: [UInt8]
	let destination: [UInt8]
	let expected: UInt16
}

// Four Noop options, Timestamp(0x04161008, 0x84161708), then zero padding.
private let checksumOptions: [UInt8] = [
	1, 1, 1, 1, 8, 10, 4, 22, 16, 8, 132, 22, 23, 8, 0, 0,
]
private let checksumHeader = TCPHeaderCase(
	sourcePort: 69,
	destinationPort: 42,
	sequenceNumber: 0x2490_0448,
	acknowledgmentNumber: 0,
	flags: 0x1ff,
	windowSize: 0x3653,
	checksum: 0,
	urgentPointer: 0xe26e,
	options: checksumOptions
)

let tcpIPv4ChecksumCases: [TCPChecksumCase] = [
	TCPChecksumCase(
		header: TCPHeaderCase(
			sourcePort: 0,
			destinationPort: 0,
			sequenceNumber: 40905,
			acknowledgmentNumber: 0,
			flags: 0,
			windowSize: 0,
			checksum: 0,
			urgentPointer: 0,
			options: []
		),
		payload: [1, 2, 3, 4, 5, 6, 7, 8],
		source: [0, 0, 0, 0],
		destination: [0, 0, 0, 0],
		expected: 0
	),
	TCPChecksumCase(
		header: checksumHeader,
		payload: [1, 2, 3, 4, 5, 6, 7, 8],
		source: [192, 168, 1, 42],
		destination: [192, 168, 1, 1],
		expected: 0xdeeb
	),
	TCPChecksumCase(
		header: checksumHeader,
		payload: [1, 2, 3, 4, 5, 6, 7, 8, 9],
		source: [192, 168, 1, 42],
		destination: [192, 168, 1, 1],
		expected: 0xd5ea
	),
]

let tcpIPv6ChecksumCase = TCPChecksumCase(
	header: checksumHeader,
	payload: [51, 52, 53, 54, 55, 56, 57, 58],
	source: Array(1...16),
	destination: Array(21...36),
	expected: 0x786e
)
