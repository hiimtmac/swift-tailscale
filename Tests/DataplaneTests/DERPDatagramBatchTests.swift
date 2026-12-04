// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Keys
import NIOCore
import Testing
import Tunnel

@testable import DataplaneNative

@Suite("Relay datagram batches")
struct DERPDatagramBatchTests {
	@Test("Each datagram holds exactly its packet's bytes, for empty and differently sized packets")
	func slicesMatchPackets() {
		let contents: [[UInt8]] = [1, 0, 1420, 37, 1280].enumerated().map { index, size in
			(0..<size).map { UInt8(truncatingIfNeeded: $0 &+ index &* 31) }
		}
		var packets = UniqueArray<Tunnel::Packet>()
		for bytes in contents { packets.append(Tunnel::Packet(bytes.span)) }
		let peer = NodePublicKey(bytes: .init(repeating: 7))
		let datagrams = DERPDatagram.batch(packets, to: peer)
		#expect(datagrams.count == contents.count)
		for (index, bytes) in contents.enumerated() {
			#expect(datagrams[index].peer == peer)
			#expect(Array(datagrams[index].payload.readableBytesView) == bytes)
		}
	}
}
