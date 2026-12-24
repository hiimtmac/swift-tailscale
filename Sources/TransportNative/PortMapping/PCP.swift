// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// Port Control Protocol (RFC 6887) requests and responses, after Go v1.106.3
/// `net/portmapper/pcp.go`. See <doc:PortMapping>.
package enum PCP {
	package typealias Nonce = InlineArray<12, UInt8>
	static let version: UInt8 = 2
	private static let map: UInt8 = 1
	private static let reply: UInt8 = 0x80
	private static let udp: UInt8 = 17

	package enum ResultCode {
		package static let success: UInt8 = 0
		package static let notAuthorized: UInt8 = 2
		/// Another NAT sits between this host and the gateway.
		package static let addressMismatch: UInt8 = 12
	}

	/// Asks whether a PCP server is present (RFC 6887 section 14.1).
	package static func announceRequest(client: IPAddress) -> [UInt8] {
		header(opcode: 0, lifetime: 0, client: client)
	}

	/// Asks for a UDP mapping. Renewals and deletions repeat the original
	/// nonce. A deletion has lifetime zero and suggests no port (section 15.1).
	package static func mapRequest(
		client: IPAddress,
		internalPort: UInt16,
		externalPort: UInt16,
		externalAddress: IPAddress = .v4([0, 0, 0, 0]),
		lifetime: UInt32,
		nonce: Nonce
	) -> [UInt8] {
		var bytes = header(opcode: map, lifetime: lifetime, client: client)
		for index in nonce.indices { bytes.append(nonce[index]) }
		bytes += [udp, 0, 0, 0]
		bytes.append(bigEndian: internalPort)
		bytes.append(bigEndian: externalPort)
		bytes.append(mapped: externalAddress)
		return bytes
	}

	private static func header(
		opcode: UInt8,
		lifetime: UInt32,
		client: IPAddress
	) -> [UInt8] {
		var bytes: [UInt8] = [version, opcode, 0, 0]
		bytes.append(bigEndian: lifetime)
		bytes.append(mapped: client)
		return bytes
	}

	/// The 24-byte header every response starts with.
	package struct Response: Equatable, Sendable {
		package let opcode: UInt8
		package let result: UInt8
		package let lifetime: UInt32
		package let epoch: UInt32

		package var isAnnouncement: Bool { opcode == PCP.reply }

		package init?(_ bytes: Span<UInt8>) {
			guard bytes.count >= 24, bytes[0] == version else { return nil }
			opcode = bytes[1]
			result = bytes[3]
			lifetime = bytes.bytes.load(fromByteOffset: 4, as: UInt32.self).bigEndian
			epoch = bytes.bytes.load(fromByteOffset: 8, as: UInt32.self).bigEndian
		}
	}

	package struct MapResponse: Sendable {
		package let header: Response
		package let nonce: Nonce
		package let externalPort: UInt16
		package let externalAddress: IPAddress

		/// Nil for a datagram that is not a complete MAP response. As in Go, the
		/// opcode is not checked and the result code is left to the caller.
		package init?(_ bytes: Span<UInt8>) {
			guard bytes.count >= 60, let header = Response(bytes) else { return nil }
			self.header = header
			nonce = Nonce { bytes[24 + $0] }
			externalPort = bytes.bytes.load(fromByteOffset: 42, as: UInt16.self).bigEndian
			let address = InlineArray<16, UInt8> { bytes[44 + $0] }
			let mapped = (0..<10).allSatisfy { address[$0] == 0 } && address[10] == 0xff && address[11] == 0xff
			externalAddress =
				mapped ? .v4([address[12], address[13], address[14], address[15]]) : .v6(address)
		}
	}
}

extension [UInt8] {
	/// Sixteen address bytes, with IPv4 in its IPv4-mapped IPv6 form.
	fileprivate mutating func append(mapped address: IPAddress) {
		if address.isIPv4 { self += [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff] }
		for index in 0..<address.byteCount { append(address[index]) }
	}
}
