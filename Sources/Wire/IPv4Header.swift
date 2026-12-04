// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Owned fields for construction. Length, protocol and checksum come from the packet.
@usableFromInline
package struct IPv4Header: Sendable {
	package var source: InlineArray<4, UInt8>
	package var destination: InlineArray<4, UInt8>
	package var timeToLive: UInt8
	package var dscp: UInt8 = 0
	package var ecn: UInt8 = 0
	package var identification: UInt16 = 0
	package var dontFragment: Bool = true
	package var moreFragments: Bool = false
	package var fragmentOffset: UInt16 = 0
	private var optionStorage: InlineArray<40, UInt8> = .init(repeating: 0)
	package private(set) var optionsLength: Int = 0

	@usableFromInline
	package init(
		source: InlineArray<4, UInt8>,
		destination: InlineArray<4, UInt8>,
		timeToLive: UInt8 = 64
	) {
		self.source = source
		self.destination = destination
		self.timeToLive = timeToLive
	}

	/// IPv4 options must already be padded to four bytes, as in etherparse.
	package mutating func setOptions(_ bytes: Span<UInt8>) throws(PacketBuildError) {
		guard bytes.count <= 40, bytes.count % 4 == 0 else {
			throw .invalidIPv4OptionsLength(bytes.count)
		}
		for i in bytes.indices { optionStorage[i] = bytes[i] }
		optionsLength = bytes.count
	}

	package var options: Span<UInt8> {
		@_lifetime(borrow self)
		get { optionStorage.span.extracting(..<optionsLength) }
	}
	package var headerLength: Int { 20 + optionsLength }

	func validate() throws(PacketBuildError) {
		guard dscp <= 63 else { throw .invalidDSCP(dscp) }
		guard ecn <= 3 else { throw .invalidECN(ecn) }
		guard fragmentOffset <= 0x1fff else { throw .invalidFragmentOffset(fragmentOffset) }
	}

	func write(
		payloadLength: Int,
		protocolNumber: UInt8,
		to output: inout OutputSpan<UInt8>
	) {
		// Upper 4 bits: version 4; lower 4 bits: IHL in 32-bit words.
		output.append(0x40 | UInt8(headerLength / 4))
		output.append(dscp << 2 | ecn)
		output.appendNetwork(UInt16(headerLength + payloadLength))
		output.appendNetwork(identification)
		// 0x4000: DF; 0x2000: MF; low 13 bits: offset in 8-byte units.
		output.appendNetwork(
			fragmentOffset | (dontFragment ? 0x4000 : 0) | (moreFragments ? 0x2000 : 0)
		)
		output.append(timeToLive)
		output.append(protocolNumber)
		output.appendNetwork(UInt16(0))
		output.appendBytes(source.span)
		output.appendBytes(destination.span)
		output.appendBytes(options)
	}
}
