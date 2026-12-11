// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Router inputs from tailscale-rs b44db0da2dc2, ts_dataplane/src/*_router.
import BART
import Compatibility
import Dataplane
import Tunnel

func v4Packet(
	_ destination: InlineArray<4, UInt8>,
	_ payload: String
) -> [UInt8] {
	var bytes = [UInt8](repeating: 0, count: 20)
	bytes[0] = 0x45
	for i in 0..<4 { bytes[16 + i] = destination[i] }
	bytes.append(contentsOf: payload.utf8)
	return bytes
}

func packets(_ inputs: [[UInt8]]) -> UniqueArray<Packet> {
	var result = UniqueArray<Packet>()
	for bytes in inputs { result.append(Packet(bytes.span)) }
	return result
}

func batchContents(_ packets: borrowing UniqueArray<Packet>) -> [[UInt8]] {
	var result: [[UInt8]] = []
	for i in packets.indices { result.append(packets[i].packetContents()) }
	return result
}

func batchContents(_ packets: borrowing UniqueArray<ClassifiedPacket>) -> [[UInt8]] {
	var result: [[UInt8]] = []
	for i in packets.indices { result.append(packets[i].packet.packetContents()) }
	return result
}

extension Packet {
	func packetContents() -> [UInt8] {
		let bytes = self.bytes
		var result: [UInt8] = []
		for i in bytes.indices { result.append(bytes[i]) }
		return result
	}
}

extension PacketBatches {
	func contents() -> [Destination: [[UInt8]]] {
		var values: [Destination: [[UInt8]]] = [:]
		let batches = self.batches
		for i in batches.indices {
			values[batches[i].destination] = batchContents(batches[i].packets)
		}
		return values
	}
}
