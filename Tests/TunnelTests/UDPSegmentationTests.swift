// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import NIOCore
import Testing
import Tunnel
import TunnelIO

@Suite("Direct UDP send segmentation")
struct UDPSegmentationTests {
	private static let address = try! SocketAddress(ipAddress: "192.0.2.1", port: 41641)

	private static func packets(_ sizes: [Int]) -> UniqueArray<Packet> {
		var packets = UniqueArray<Packet>()
		for (index, size) in sizes.enumerated() {
			let bytes = [UInt8](repeating: UInt8(index), count: size)
			packets.append(Packet(bytes.span))
		}
		return packets
	}

	@Test(
		"Equal-size runs share a buffer; a shorter packet may end a run",
		arguments: [
			([100, 100, 100, 60, 100], [[0, 1, 2, 3], [4]]),
			([100, 120, 120], [[0], [1, 2]]),
			([50], [[0]]),
			([80, 80, 90, 90], [[0, 1], [2, 3]]),
		]
	)
	func grouping(
		sizes: [Int],
		groups: [[Int]]
	) {
		for enabled in [true, false] {
			let policy = UDPSegmentationOffload(enabled: enabled)
			let datagrams = UDPDriver.datagrams(for: Self.packets(sizes), to: Self.address, offload: policy)
			let expected = enabled ? groups : sizes.indices.map { [$0] }
			#expect(datagrams.count == expected.count)
			for (datagram, group) in zip(datagrams, expected) {
				#expect(datagram.remoteAddress == Self.address)
				let bytes = group.flatMap { [UInt8](repeating: UInt8($0), count: sizes[$0]) }
				#expect(datagram.data == ByteBuffer(bytes: bytes))
				#expect(datagram.metadata?.segmentSize == (group.count > 1 ? sizes[group[0]] : nil))
			}
		}
	}

	@Test("A run respects the segment count and UDP payload limits")
	func limits() {
		let policy = UDPSegmentationOffload(enabled: true)
		let many = UDPDriver.datagrams(
			for: Self.packets(Array(repeating: 100, count: 70)),
			to: Self.address,
			offload: policy
		)
		#expect(many.map { $0.data.readableBytes } == [1600, 1600, 1600, 1600, 600])
		let large = UDPDriver.datagrams(
			for: Self.packets(Array(repeating: 1400, count: 50)),
			to: Self.address,
			offload: policy
		)
		#expect(large.map { $0.data.readableBytes / 1400 } == [16, 16, 16, 2])
		#expect(large.allSatisfy { $0.data.readableBytes <= 65507 })
	}

	// Go v1.106 `net/batching` Test_linuxBatchingConn_coalesceMessages,
	// neverGSOEqualTail cases (U6): each group lists packet indices, and
	// `sentinel` marks a group that ends with Go's 1-byte 0x07 tail.
	struct SentinelCase: Sendable, CustomTestStringConvertible {
		let name: String
		let sizes: [Int]
		let groups: [[Int]]
		let sentinel: [Bool]
		var testDescription: String { name }
	}

	static let sentinelCases: [SentinelCase] = [
		SentinelCase(name: "two-equal-len-appends-sentinel", sizes: [3, 3], groups: [[0, 1]], sentinel: [true]),
		SentinelCase(name: "smaller-tail-no-sentinel", sizes: [3, 2], groups: [[0, 1]], sentinel: [false]),
		SentinelCase(
			name: "one-byte-tail-not-coalesced",
			sizes: [2, 1],
			groups: [[0], [1]],
			sentinel: [false, false]
		),
		SentinelCase(
			name: "batch-boundary-sentinel-on-prior-batch",
			sizes: [3, 3, 3, 5],
			groups: [[0, 1, 2], [3]],
			sentinel: [true, false]
		),
		SentinelCase(name: "single-packet-no-sentinel", sizes: [3], groups: [[0]], sentinel: [false]),
		SentinelCase(
			name: "equal-then-smaller-tail-then-equal",
			sizes: [3, 3, 2, 3],
			groups: [[0, 1, 2], [3]],
			sentinel: [false, false]
		),
		SentinelCase(
			name: "one-byte-packets-not-coalesced",
			sizes: [1, 1],
			groups: [[0], [1]],
			sentinel: [false, false]
		),
	]

	@Test(
		"Test_linuxBatchingConn_coalesceMessages: never-gso-equal-tail appends a 1-byte sentinel to equal-length runs",
		arguments: sentinelCases
	)
	func sentinelTail(_ test: SentinelCase) {
		let datagrams = UDPDriver.datagrams(
			for: Self.packets(test.sizes),
			to: Self.address,
			offload: UDPSegmentationOffload(enabled: true),
			switches: UDPOffloadSwitches(appendsSentinelTail: true)
		)
		#expect(datagrams.count == test.groups.count)
		for index in datagrams.indices where index < test.groups.count {
			let group = test.groups[index]
			var bytes = group.flatMap { [UInt8](repeating: UInt8($0), count: test.sizes[$0]) }
			if test.sentinel[index] { bytes.append(0x07) }
			#expect(datagrams[index].data == ByteBuffer(bytes: bytes))
			#expect(datagrams[index].metadata?.segmentSize == (group.count > 1 ? test.sizes[group[0]] : nil))
		}
	}

	@Test("never-gso-equal-tail leaves room for the sentinel in the segment and payload limits")
	func sentinelLimits() {
		let switches = UDPOffloadSwitches(appendsSentinelTail: true)
		let policy = UDPSegmentationOffload(enabled: true)
		let many = UDPDriver.datagrams(
			for: Self.packets(Array(repeating: 100, count: 70)),
			to: Self.address,
			offload: policy,
			switches: switches
		)
		#expect(many.map { $0.data.readableBytes } == [1501, 1501, 1501, 1501, 1001])
		let large = UDPDriver.datagrams(
			for: Self.packets(Array(repeating: 1400, count: 50)),
			to: Self.address,
			offload: policy,
			switches: switches
		)
		#expect(large.map { $0.data.readableBytes / 1400 } == [15, 15, 15, 5])
		#expect(large.allSatisfy { $0.data.readableBytes <= 65507 })
	}

	@Test("disable-udp-gso sends every packet as its own datagram while the kernel supports segmentation")
	func segmentationDisabled() {
		let sizes = [100, 100, 100, 60]
		let datagrams = UDPDriver.datagrams(
			for: Self.packets(sizes),
			to: Self.address,
			offload: UDPSegmentationOffload(enabled: true),
			switches: UDPOffloadSwitches(disablesSegmentation: true, appendsSentinelTail: true)
		)
		#expect(datagrams.map { $0.data.readableBytes } == sizes)
		#expect(datagrams.allSatisfy { $0.metadata == nil })
	}

	@Test("A peer's 1-byte sentinel is dropped without disturbing the session")
	func sentinelReceived() throws {
		var pair = EndpointPair()
		try pair.establish()
		pair.aToB = [[0x07]]
		try pair.recvB(10)
		#expect(pair.bToA.isEmpty && pair.localB.isEmpty)
		try pair.sendA(11, [2])
		try pair.recvB(12)
		#expect(pair.localB == [EndpointPair.packet(2)])
	}
}
