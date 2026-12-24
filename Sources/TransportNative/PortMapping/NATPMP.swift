// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// NAT-PMP (RFC 6886) requests and responses, after Go v1.106.3
/// `net/portmapper/portmapper.go`. See <doc:PortMapping>.
package enum NATPMP {
	/// NAT-PMP and PCP share this gateway port.
	package static let port = 5351
	/// The two-hour lifetime RFC 6886 recommends.
	package static let lifetime: UInt32 = 7200
	static let version: UInt8 = 0
	private static let mapUDP: UInt8 = 1
	private static let reply: UInt8 = 0x80

	/// Asks the gateway for its public address.
	package static let addressRequest: [UInt8] = [0, 0]

	/// Asks for a UDP mapping. `externalPort` zero leaves the choice to the
	/// gateway; `lifetime` zero deletes the mapping.
	package static func mapRequest(
		internalPort: UInt16,
		externalPort: UInt16,
		lifetime: UInt32
	) -> [UInt8] {
		var bytes: [UInt8] = [version, mapUDP, 0, 0]
		bytes.append(bigEndian: internalPort)
		bytes.append(bigEndian: externalPort)
		bytes.append(bigEndian: lifetime)
		return bytes
	}

	package enum Reply: Equatable, Sendable {
		/// Nil when the gateway has no address yet and reports 0.0.0.0.
		case publicAddress(IPAddress?)
		case mapped(internalPort: UInt16, externalPort: UInt16, lifetime: UInt32)
		case other(opcode: UInt8)
	}

	package struct Response: Equatable, Sendable {
		/// Zero is success; any other value leaves `reply` meaningless.
		package let result: UInt16
		/// Seconds since the gateway's mapping table was last reset.
		package let epoch: UInt32
		package let reply: Reply

		package init?(_ bytes: Span<UInt8>) {
			guard bytes.count >= 12, bytes[0] == version else { return nil }
			let raw = bytes.bytes
			result = raw.load(fromByteOffset: 2, as: UInt16.self).bigEndian
			epoch = raw.load(fromByteOffset: 4, as: UInt32.self).bigEndian
			switch bytes[1] {
			case NATPMP.reply | mapUDP:
				guard bytes.count == 16 else { return nil }
				reply = .mapped(
					internalPort: raw.load(fromByteOffset: 8, as: UInt16.self).bigEndian,
					externalPort: raw.load(fromByteOffset: 10, as: UInt16.self).bigEndian,
					lifetime: raw.load(fromByteOffset: 12, as: UInt32.self).bigEndian
				)
			case NATPMP.reply:
				guard bytes.count == 12 else { return nil }
				let address = IPAddress.v4([bytes[8], bytes[9], bytes[10], bytes[11]])
				reply = .publicAddress(address == .v4([0, 0, 0, 0]) ? nil : address)
			case let opcode:
				reply = .other(opcode: opcode)
			}
		}
	}
}

extension [UInt8] {
	mutating func append(bigEndian value: some FixedWidthInteger) {
		for shift in stride(from: value.bitWidth - 8, through: 0, by: -8) {
			append(UInt8(truncatingIfNeeded: value >> shift))
		}
	}
}
