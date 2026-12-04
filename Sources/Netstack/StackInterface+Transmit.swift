// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Tunnel
import Wire

extension StackInterface {
	mutating func transmitRaw(
		_ id: Int,
		packet: borrowing Packet
	) throws(NetstackError) -> UniqueArray<Packet> {
		guard id >= 0, id < rawSockets.count, !rawSockets[id].closed else { throw .invalidSocket }
		guard packet.count <= configuration.rawBufferSize else { throw .packetTooLarge }
		let bytes = packet.bytes
		// Raw transmission recomputes IPv4 checksums before parsing. The reference
		// filters protocol, but does not enforce the raw socket's receive IP family.
		guard let header = StackIPHeader(bytes, verifyChecksum: false),
			header.protocolNumber == rawSockets[id].protocolNumber
		else { return UniqueArray() }
		precondition(!header.destination.stackUnspecified)
		return dispatch(header, payload: bytes.extracting(header.payloadRange))
	}

	mutating func dispatch(
		_ header: StackIPHeader,
		payload: Span<UInt8>
	) -> UniqueArray<Packet> {
		let id = nextFragmentID
		nextFragmentID &+= 1
		let size = header.headerLength + payload.count
		var result = UniqueArray<Packet>()
		if size <= configuration.mtu {
			let bytes = header.encode(payload)
			result.append(Packet(bytes.span))
			return result
		}
		// IPv6 fragmentation is not implemented by the selected dependency. Its
		// IPv4 staging buffer is fixed even though receive reassembly uses Vec.
		guard header.ipv4, size <= 1500 else { return result }
		// Fragment offsets count 8-byte units (RFC 791), so non-final payloads are multiples of 8.
		let chunk = (configuration.mtu - 20) / 8 * 8
		var offset = 0
		while offset < payload.count {
			let length = min(chunk, payload.count - offset)
			let more = offset + length < payload.count
			var bytes = header.encode(payload.extracting(offset..<(offset + length)))
			bytes[4] = UInt8(id >> 8)
			bytes[5] = UInt8(truncatingIfNeeded: id)
			let flags = UInt16(offset / 8) | (more ? 0x2000 : 0)
			bytes[6] = UInt8(flags >> 8)
			bytes[7] = UInt8(truncatingIfNeeded: flags)
			bytes[10] = 0
			bytes[11] = 0
			var sum = Sum16BitWords()
			sum.add(bytes.span.extracting(..<20))
			bytes[10] = UInt8(sum.onesComplement >> 8)
			bytes[11] = UInt8(truncatingIfNeeded: sum.onesComplement)
			result.append(Packet(bytes.span))
			offset += length
		}
		return result
	}
}
