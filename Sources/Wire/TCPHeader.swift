// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Owned TCP fields. Acknowledgment and urgent values are preserved even when
/// their flags are clear, matching etherparse's tcp_header entry point.
@usableFromInline
package struct TCPHeader: Sendable {
	package var sourcePort: UInt16
	package var destinationPort: UInt16
	package var sequenceNumber: UInt32
	package var acknowledgmentNumber: UInt32 = 0
	package var windowSize: UInt16
	package var urgentPointer: UInt16 = 0
	package var ns = false
	package var fin = false
	package var syn = false
	package var rst = false
	package var psh = false
	package var ack = false
	package var urg = false
	package var ece = false
	package var cwr = false
	private var optionStorage: InlineArray<40, UInt8> = .init(repeating: 0)
	package private(set) var optionsLength: Int = 0

	package init(
		sourcePort: UInt16,
		destinationPort: UInt16,
		sequenceNumber: UInt32 = 0,
		windowSize: UInt16 = 0
	) {
		self.sourcePort = sourcePort
		self.destinationPort = destinationPort
		self.sequenceNumber = sequenceNumber
		self.windowSize = windowSize
	}

	/// Raw options are zero-padded to the next four-byte boundary.
	package mutating func setOptions(_ bytes: Span<UInt8>) throws(PacketBuildError) {
		guard bytes.count <= 40 else { throw .invalidTCPOptionsLength(bytes.count) }
		let padded = (bytes.count + 3) / 4 * 4
		for i in bytes.indices { optionStorage[i] = bytes[i] }
		for i in bytes.count..<padded { optionStorage[i] = 0 }
		optionsLength = padded
	}

	package var options: Span<UInt8> {
		@_lifetime(borrow self)
		get { optionStorage.span.extracting(..<optionsLength) }
	}
	package var headerLength: Int { 20 + optionsLength }

	func write(to output: inout OutputSpan<UInt8>) {
		output.appendNetwork(sourcePort)
		output.appendNetwork(destinationPort)
		output.appendNetwork(sequenceNumber)
		output.appendNetwork(acknowledgmentNumber)
		// Upper 4 bits: data offset in 32-bit words; bit 0: NS.
		output.append(UInt8(headerLength / 4) << 4 | (ns ? 1 : 0))
		let low: UInt8 = (fin ? 1 : 0) | (syn ? 2 : 0) | (rst ? 4 : 0) | (psh ? 8 : 0)
		let high: UInt8 = (ack ? 16 : 0) | (urg ? 32 : 0) | (ece ? 64 : 0) | (cwr ? 128 : 0)
		output.append(low | high)
		output.appendNetwork(windowSize)
		output.appendNetwork(UInt16(0))
		output.appendNetwork(urgentPointer)
		output.appendBytes(options)
	}
}
