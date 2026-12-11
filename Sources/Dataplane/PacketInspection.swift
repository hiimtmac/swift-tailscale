// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
package import PacketFilter
import Wire

package struct PacketInspection: Equatable, Sendable {
	package let length: Int
	// The reply class in bit 16 and the UDP source port below it. One word ahead of `info`
	// keeps the result's tail as it was: fields after `info` made callers copying the result
	// read across mismatched stores.
	private let replyBits: UInt32
	package let info: PacketInfo

	package init(length: Int, info: PacketInfo, isReply: Bool, udpSourcePort: UInt16) {
		self.length = length
		self.info = info
		replyBits = (isReply ? 1 << 16 : 0) | UInt32(udpSourcePort)
	}

	/// A TCP segment other than a bare SYN, or an ICMP echo reply or error. Go admits these
	/// without a grant (DP3); fragments are never classified.
	package var isReply: Bool { replyBits >> 16 != 0 }
	/// The source port of an unfragmented UDP datagram, otherwise 0. Port 0 means the
	/// sender expects no reply (RFC 768), so it never needs a flow either.
	package var udpSourcePort: UInt16 { UInt16(truncatingIfNeeded: replyBits) }
}

extension PacketInspection {
	/// This packet's UDP addresses and ports, for reply flow tracking (DP4).
	package var udpFlow: ReplyFlows.Flow? {
		guard udpSourcePort != 0 else { return nil }
		return ReplyFlows.Flow(
			source: info.src,
			sourcePort: udpSourcePort,
			destination: info.dst,
			destinationPort: info.port
		)
	}
}

extension PacketInspection {
	/// Applies the IP-declared padding boundary and etherparse's strict
	/// IP/extension/transport slicing rules. Checksums are not validated here.
	// Swift 6.4.1 otherwise adds a static-method specialization wrapper that
	// copies this result through its stack. This restores the measured pre-move
	// inspection cost without changing parsing.
	@inline(always)
	package static func inspect(_ bytes: Span<UInt8>) -> PacketInspection? {
		do {
			guard !bytes.isEmpty else { return nil }
			let source: IPAddress
			let destination: IPAddress
			let length: Int
			var offset: Int
			var proto: UInt8
			var fragmented: Bool
			let ipv6 = bytes[0] >> 4 == 6
			if ipv6 {
				let header = try IPv6HeaderView(bytes)
				source = .v6(header.source)
				destination = .v6(header.destination)
				length = 40 + Int(header.payloadLength)
				offset = 40
				proto = header.nextHeader
				fragmented = false
			} else {
				let header = try IPv4HeaderView(bytes)
				_ = try header.payloadLength()
				source = .v4(header.source)
				destination = .v4(header.destination)
				length = Int(header.totalLength)
				offset = header.headerLength
				proto = header.protocolNumber
				fragmented = header.isFragmentingPayload
			}
			guard length <= bytes.count else { return nil }
			// IPv4 permits one AH; IPv6 follows all supported extension headers.
			// Every iteration consumes at least eight bytes, bounding work by input size.
			var firstExtension = true
			// 51: AH. IPv6 extensions: 0 hop-by-hop, 43 routing, 44 fragment, 60 destination options.
			while proto == 51 || (ipv6 && (proto == 0 || proto == 43 || proto == 44 || proto == 60)) {
				guard length - offset >= 8 else { return nil }
				let size: Int
				switch proto {
				case 51:
					guard bytes[offset + 1] != 0 else { return nil }
					// RFC 4302: AH length is in 4-byte units, minus 2.
					size = (Int(bytes[offset + 1]) + 2) * 4
				case 44:
					size = 8
					let flags = bytes.bytes.load(fromByteOffset: offset + 2, as: UInt16.self).bigEndian
					// RFC 8200: offset occupies bits 15...3; M is bit 0. Reference
					// difference DP1 from etherparse 0.19.0's 0xff9f mask.
					// Reserved bits 2/1 do not imply fragmentation; see the
					// `Sources/Dataplane/Dataplane.docc/PacketProcessing.md` article.
					fragmented = fragmented || flags & 0xfff9 != 0
				default:
					guard proto != 0 || firstExtension else { return nil }
					// RFC 8200: length in 8-byte units, not counting the first 8.
					size = (Int(bytes[offset + 1]) + 1) * 8
				}
				guard size <= length - offset else { return nil }
				proto = bytes[offset]
				offset += size
				firstExtension = false
				if !ipv6 { break }
			}
			var port: UInt16 = 0
			var reply = false
			var udpSourcePort: UInt16 = 0
			if !fragmented {
				let payload = bytes.extracting(offset..<length)
				switch proto {
				case 17:
					let udp = try UDPHeaderView(payload)
					guard
						udp.length == 0
							|| (udp.length >= 8 && Int(udp.length) <= payload.count)
					else { return nil }
					port = udp.destinationPort
					udpSourcePort = udp.sourcePort
				case 6:
					let tcp = try TCPHeaderView(payload)
					port = tcp.destinationPort
					// Go's IsTCPSyn: flags & (SYN|ACK) == SYN.
					reply = !tcp.syn || tcp.ack
				case 1:
					let icmp = try ICMPv4View(payload)
					// Echo reply; destination unreachable, time exceeded, parameter problem.
					guard !ipv6 else { break }
					reply =
						switch icmp.type {
						case 0: icmp.code == 0
						case 3, 11, 12: true
						default: false
						}
				case 58:
					let icmp = try ICMPv6View(payload)
					// Echo reply; destination unreachable, packet too big, time exceeded, parameter problem.
					guard ipv6 else { break }
					reply =
						switch icmp.type {
						case 129: icmp.code == 0
						case 1...4: true
						default: false
						}
				default: break
				}
			}
			return PacketInspection(
				length: length,
				info: PacketInfo(src: source, dst: destination, ipProto: IpProto(Int64(proto)), port: port),
				isReply: reply,
				udpSourcePort: udpSourcePort
			)
		} catch {
			// Malformed IP/transport headers are rejected by this inspection boundary.
			return nil
		}
	}
}
