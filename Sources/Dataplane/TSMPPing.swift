// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Wire

/// A TSMP ping from a peer, answered inside the tunnel without passing the
/// packet filter, as Go's `tstun.injectOutboundPong` answers
/// `tailscale ping --tsmp`. After the IP header, a request is `p` and 8 opaque
/// bytes; the reply is `o`, the same bytes and the replier's peer API port.
package struct TSMPPingRequest: Sendable {
	static let pingType: UInt8 = 0x70  // 'p'
	static let pongType: UInt8 = 0x6f  // 'o'

	let source: IPAddress
	let destination: IPAddress
	let data: InlineArray<8, UInt8>
	/// The IPv4 identification or IPv6 flow label, which the reply inverts.
	let identification: UInt32

	/// Go's `AsTSMPPing`: TSMP with at least 9 payload bytes starting with `p`.
	init?(packet bytes: Span<UInt8>) {
		guard !bytes.isEmpty else { return nil }
		let payload: Span<UInt8>
		if bytes[0] >> 4 == 6 {
			guard let header = try? IPv6HeaderView(bytes), header.nextHeader == TSMPDiscoKeyAdvertisement.ipProtocol,
				40 + Int(header.payloadLength) <= bytes.count
			else { return nil }
			source = .v6(header.source)
			destination = .v6(header.destination)
			identification = header.flowLabel
			payload = bytes.extracting(40..<(40 + Int(header.payloadLength)))
		} else {
			guard let header = try? IPv4HeaderView(bytes),
				header.protocolNumber == TSMPDiscoKeyAdvertisement.ipProtocol,
				header.headerLength <= Int(header.totalLength), Int(header.totalLength) <= bytes.count
			else { return nil }
			source = .v4(header.source)
			destination = .v4(header.destination)
			identification = UInt32(header.identification)
			payload = bytes.extracting(header.headerLength..<Int(header.totalLength))
		}
		guard payload.count >= 9, payload[0] == Self.pingType else { return nil }
		data = InlineArray { payload[1 + $0] }
	}

	/// Go's `TSMPPongReply` from `ToResponse`: addresses swapped, the
	/// identification (or 20-bit flow label) inverted, TTL 64 and no flags. This
	/// node serves no peer API, so the port is 0, which Go reads as none.
	var pong: [UInt8] {
		var payload = [UInt8](repeating: 0, count: 11)
		payload[0] = Self.pongType
		for index in 0..<8 { payload[1 + index] = data[index] }
		let ip: PacketIPHeader
		switch (destination, source) {
		case (.v4(let source), .v4(let destination)):
			var header = IPv4Header(source: source, destination: destination)
			header.dontFragment = false
			header.identification = ~UInt16(truncatingIfNeeded: identification)
			ip = .ipv4(header)
		case (.v6(let source), .v6(let destination)):
			var header = IPv6Header(source: source, destination: destination)
			header.flowLabel = ~identification & 0x000f_ffff
			ip = .ipv6(header)
		default:
			preconditionFailure("A parsed IP header has one address family")
		}
		let builder = PacketBuilder(ip: ip, transport: .raw(protocolNumber: TSMPDiscoKeyAdvertisement.ipProtocol))
		var bytes = UniqueArray<UInt8>(capacity: (source.isIPv4 ? 20 : 40) + payload.count)
		do {
			try bytes.edit { output throws(PacketBuildError) in try builder.write(payload: payload.span, to: &output) }
		} catch {
			preconditionFailure("A TSMP pong always fits an IP packet")
		}
		let span = bytes.span
		var result: [UInt8] = []
		result.reserveCapacity(span.count)
		for index in span.indices { result.append(span[index]) }
		return result
	}
}
