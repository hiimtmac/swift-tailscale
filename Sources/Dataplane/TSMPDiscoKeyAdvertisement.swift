// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
import Compatibility
package import Keys
import Wire

/// A peer's disco key, sent inside the WireGuard tunnel as soon as a session
/// is established: Go's `packet.TSMPDiscoKeyAdvertisement` (capability
/// version 144; DX6). A receiver learns a restarted peer's new disco key at
/// once, instead of waiting for control's next map.
///
/// After an IPv4 or IPv6 header with protocol 99 (TSMP), the payload is the
/// type byte `a` and the 32 key bytes.
package struct TSMPDiscoKeyAdvertisement: Sendable, Equatable {
	/// IP protocol 99, Tailscale's TSMP.
	package static let ipProtocol: UInt8 = 99
	/// `TSMPTypeDiscoAdvertisement`.
	static let type: UInt8 = 0x61
	static let payloadLength = 33

	package let source: IPAddress
	package let destination: IPAddress
	package let key: DiscoPublicKey

	/// Nil when the addresses are of different families.
	package init?(
		source: IPAddress,
		destination: IPAddress,
		key: DiscoPublicKey
	) {
		guard source.isIPv4 == destination.isIPv4 else { return nil }
		self.source = source
		self.destination = destination
		self.key = key
	}

	/// The plaintext IP packet, as Go's `Marshal` builds it: no IPv4
	/// identification or flags, and a TTL or hop limit of 64. At 53 or 73 bytes
	/// it is far below wireguard-go's 512-byte priority-message limit.
	package var packet: [UInt8] {
		var payload = [UInt8](repeating: Self.type, count: Self.payloadLength)
		let keyBytes = key.bytes
		for index in keyBytes.indices { payload[1 + index] = keyBytes[index] }
		let ip: PacketIPHeader
		switch (source, destination) {
		case (.v4(let source), .v4(let destination)):
			var header = IPv4Header(source: source, destination: destination)
			header.dontFragment = false
			ip = .ipv4(header)
		case (.v6(let source), .v6(let destination)):
			ip = .ipv6(IPv6Header(source: source, destination: destination))
		default:
			preconditionFailure("TSMPDiscoKeyAdvertisement families were checked at initialization")
		}
		let builder = PacketBuilder(ip: ip, transport: .raw(protocolNumber: Self.ipProtocol))
		var bytes = UniqueArray<UInt8>(capacity: (source.isIPv4 ? 20 : 40) + payload.count)
		do {
			try bytes.edit { output throws(PacketBuildError) in try builder.write(payload: payload.span, to: &output) }
		} catch {
			preconditionFailure("A TSMP disco key advertisement always fits an IP packet")
		}
		// 53 or 73 bytes, built once per peer per map update.
		let span = bytes.span
		var result: [UInt8] = []
		result.reserveCapacity(span.count)
		for index in span.indices { result.append(span[index]) }
		return result
	}

	/// Parses a decrypted inbound IP packet, as Go's `AsTSMPDiscoAdvertisement`
	/// does: TSMP with at least 33 payload bytes starting with `a`. A zero key
	/// parses; the receiver ignores it.
	package init?(packet bytes: Span<UInt8>) {
		guard !bytes.isEmpty else { return nil }
		let source: IPAddress
		let destination: IPAddress
		let payload: Span<UInt8>
		if bytes[0] >> 4 == 6 {
			guard let header = try? IPv6HeaderView(bytes), header.nextHeader == Self.ipProtocol,
				40 + Int(header.payloadLength) <= bytes.count
			else { return nil }
			source = .v6(header.source)
			destination = .v6(header.destination)
			payload = bytes.extracting(40..<(40 + Int(header.payloadLength)))
		} else {
			guard let header = try? IPv4HeaderView(bytes), header.protocolNumber == Self.ipProtocol,
				header.headerLength <= Int(header.totalLength), Int(header.totalLength) <= bytes.count
			else { return nil }
			source = .v4(header.source)
			destination = .v4(header.destination)
			payload = bytes.extracting(header.headerLength..<Int(header.totalLength))
		}
		guard payload.count >= Self.payloadLength, payload[0] == Self.type else { return nil }
		var key = InlineArray<32, UInt8>(repeating: 0)
		for index in 0..<32 { key[index] = payload[1 + index] }
		self.source = source
		self.destination = destination
		self.key = DiscoPublicKey(bytes: key)
	}
}
