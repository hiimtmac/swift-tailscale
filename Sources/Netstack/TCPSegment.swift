// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Tunnel
import Wire

/// Owned scalar metadata. Payload bytes remain a separate, call-scoped Span.
struct TCPSegment {
	var source: TCPEndpoint
	var destination: TCPEndpoint
	var flags: UInt8 = 0
	var sequence: UInt32 = 0
	var acknowledgment: UInt32?
	var window: UInt16 = 0
	var maximumSegmentSize: UInt16?
	var windowScale: UInt8?
	var sackPermitted = false
	var sackRange: (UInt32, UInt32)?
	/// Up to three further SACK blocks after `sackRange` (RFC 2018 allows four
	/// without timestamps). smoltcp reports one; gVisor reports up to four.
	var additionalSACKRanges: InlineArray<3, (UInt32, UInt32)> = .init(repeating: (0, 0))
	var additionalSACKCount = 0
	/// SACK blocks a received segment carried, for RFC 6675 loss detection.
	var sackBlocks: TCPSelectiveAcknowledgment?
	var carriesSACK: Bool {
		get { sackBlocks != nil }
		// Tests mark a segment as SACK-bearing without block contents.
		set { sackBlocks = newValue ? sackBlocks ?? .empty : nil }
	}
	var headerLength = 20
	var syn: Bool { flags & 2 != 0 }
	var fin: Bool { flags & 1 != 0 }
	var rst: Bool { flags & 4 != 0 }

	init(
		source: TCPEndpoint,
		destination: TCPEndpoint
	) {
		self.source = source
		self.destination = destination
	}

	init?(
		_ header: StackIPHeader,
		bytes: Span<UInt8>
	) {
		guard !header.source.stackUnspecified, !header.destination.stackUnspecified,
			let view = try? TCPHeaderView(bytes), view.sourcePort != 0, view.destinationPort != 0,
			header.transportChecksum(bytes, protocolNumber: 6) == 0
		else { return nil }
		// FIN, SYN and RST bits: at most one may be set, as in smoltcp's TcpControl.
		let control = bytes[13] & 7
		guard control == 0 || control == 1 || control == 2 || control == 4 else { return nil }
		source = TCPEndpoint(address: header.source, port: view.sourcePort)
		destination = TCPEndpoint(address: header.destination, port: view.destinationPort)
		flags = bytes[13]
		sequence = view.sequenceNumber
		acknowledgment = view.ack ? view.acknowledgmentNumber : nil
		window = view.windowSize
		headerLength = view.headerLength
		// smoltcp skips well-formed unknown options. Etherparse's iterator stops at
		// them, so frame each option here and use Wire's semantic decoder
		// (`TCPOptionsIterator`) for known options. Do not change the Wire
		// iterator's reference behavior.
		let options = view.options
		var offset = 0
		while offset < options.count {
			let kind = options[offset]
			if kind == 0 { break }
			if kind == 1 {
				offset += 1
				continue
			}
			guard options.count - offset >= 2 else { return nil }
			let length = Int(options[offset + 1])
			guard length >= 2, length <= options.count - offset else { return nil }
			if kind == 2 || kind == 3 || kind == 4 || kind == 5 || kind == 8 {
				var iterator = TCPOptionsIterator(options.extracting(offset..<(offset + length)))
				guard let option = try? iterator.next() else { return nil }
				switch option {
				case .maximumSegmentSize(let value): maximumSegmentSize = value
				case .windowScale(let value): windowScale = min(value, 14)
				case .selectiveAcknowledgmentPermitted: sackPermitted = true
				case .selectiveAcknowledgment(let blocks): sackBlocks = blocks
				default: break  // Timestamps are parsed but not enabled by the wrapper.
				}
			}
			offset += length
		}
	}

	func encode(_ payload: Span<UInt8>) -> Packet {
		var options: InlineArray<40, UInt8> = .init(repeating: 0)
		var size = 0
		if let mss = maximumSegmentSize {
			options[0] = 2
			options[1] = 4
			options[2] = UInt8(mss >> 8)
			options[3] = UInt8(truncatingIfNeeded: mss)
			size = 4
		}
		if let scale = windowScale {
			options[size] = 3
			options[size + 1] = 3
			options[size + 2] = scale
			size += 3
		}
		if sackPermitted {
			options[size] = 4
			options[size + 1] = 2
			size += 2
		} else if let first = sackRange {
			let blocks = 1 + min(additionalSACKCount, 3, (40 - size - 2) / 8 - 1)
			options[size] = 5
			options[size + 1] = UInt8(2 + 8 * blocks)
			for block in 0..<blocks {
				let (left, right) = block == 0 ? first : additionalSACKRanges[block - 1]
				let start = size + 2 + block * 8
				for i in 0..<4 {
					options[start + i] = UInt8(truncatingIfNeeded: left >> ((3 - i) * 8))
					options[start + 4 + i] = UInt8(truncatingIfNeeded: right >> ((3 - i) * 8))
				}
			}
			size += 2 + 8 * blocks
		}
		let padded = (size + 3) / 4 * 4
		// Configurable internal MTUs historically permit an oversized segment and
		// narrow its IP length. Keep that rare behavior outside the bounded builder.
		if payload.count > (source.address.isIPv4 ? 65515 : 65535) - 20 - padded {
			return encodeOversized(payload, options: options.span.extracting(..<padded))
		}
		var tcp = TCPHeader(
			sourcePort: source.port,
			destinationPort: destination.port,
			sequenceNumber: sequence,
			windowSize: window
		)
		tcp.acknowledgmentNumber = acknowledgment ?? 0
		tcp.ack = acknowledgment != nil
		tcp.fin = fin
		tcp.syn = syn
		tcp.rst = rst
		tcp.psh = flags & 8 != 0
		tcp.urg = flags & 32 != 0
		tcp.ece = flags & 64 != 0
		tcp.cwr = flags & 128 != 0
		let ip: PacketIPHeader
		switch (source.address, destination.address) {
		case (.v4(let source), .v4(let destination)):
			ip = .ipv4(IPv4Header(source: source, destination: destination))
		case (.v6(let source), .v6(let destination)):
			ip = .ipv6(IPv6Header(source: source, destination: destination))
		default: preconditionFailure("IP address families must match")
		}
		do {
			try tcp.setOptions(options.span.extracting(..<size))
			let builder = PacketBuilder(ip: ip, transport: .tcp(tcp))
			let count = try builder.size(payloadLength: payload.count)
			// Write IP/TCP headers and payload once into the final packet owner.
			// The old body -> IP bytes -> Packet chain allocated three buffers;
			// PacketBuilder preserves the
			// pinned wire bytes, including option padding and both checksums.
			return try Packet(count: count) { output throws(PacketBuildError) in
				try builder.write(payload: payload, to: &output)
			}
		} catch {
			preconditionFailure("Validated TCP segment has an invalid length or options")
		}
	}

	private func encodeOversized(
		_ payload: Span<UInt8>,
		options: Span<UInt8>
	) -> Packet {
		var body = UniqueArray<UInt8>(capacity: 20 + options.count + payload.count)
		body.edit { output in
			for value in [source.port, destination.port] {
				output.append(UInt8(value >> 8))
				output.append(UInt8(truncatingIfNeeded: value))
			}
			for value in [sequence, acknowledgment ?? 0] {
				for shift in [24, 16, 8, 0] { output.append(UInt8(truncatingIfNeeded: value >> shift)) }
			}
			output.append(UInt8((20 + options.count) / 4) << 4)
			output.append((flags & ~16) | (acknowledgment == nil ? 0 : 16))
			output.append(UInt8(window >> 8))
			output.append(UInt8(truncatingIfNeeded: window))
			output.append(repeating: 0, count: 4)
		}
		body.append(copying: options)
		body.append(copying: payload)
		let ip = StackIPHeader(
			source: source.address,
			destination: destination.address,
			protocolNumber: 6
		)
		let checksum = ip.transportChecksum(body.span, protocolNumber: 6)
		body[16] = UInt8(checksum >> 8)
		body[17] = UInt8(truncatingIfNeeded: checksum)
		let bytes = ip.encode(body.span)
		return Packet(bytes.span)
	}

	func resetReply(payloadLength: Int) -> Packet {
		var reply = TCPSegment(source: destination, destination: source)
		reply.flags = 4
		reply.sequence = acknowledgment ?? 0
		if syn, acknowledgment == nil {
			reply.acknowledgment = sequence &+ UInt32(payloadLength) &+ 1
		}
		return reply.encode(Span<UInt8>())
	}
}
