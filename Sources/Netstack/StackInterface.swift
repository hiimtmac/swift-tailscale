// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
package import Compatibility
package import Tunnel
import Wire

/// Synchronous IP interface state, owned by the structured runner's actor.
package struct StackInterface: ~Copyable {
	let configuration: NetstackConfiguration
	private(set) var addresses: [IPAddress] = []
	/// Tailscale Service addresses, each with its Service's name. They are not
	/// interface addresses: only TCP covered by a ``TCPCatchAllScope/service(_:port:)``
	/// listener, or its connections, is processed; the rest is dropped silently.
	private(set) var serviceAddresses: [IPAddress: String] = [:]
	var rawSockets = UniqueArray<RawSocketState>()
	var udpSockets = UniqueArray<UDPSocketState>()
	var tcpSockets = UniqueArray<TCPSocketSlot>()
	/// Released slots, including orphans still finishing the TCP close.
	/// When zero, neither reuse nor buffer reclamation needs a socket scan.
	var releasedTCPCount = 0
	var tcpListeners: [TCPListenerState] = []
	var nextTCPGeneration: UInt64 = 0
	// sPCG32 state after the wrapper's seed-zero draw for `nextFragmentID`.
	var tcpRandomState: UInt64 = 0x7590_ef39
	/// N15: the per-stack secret for RFC 6528 sequence numbers.
	var tcpSequenceSecret: UInt64? = nil
	var tcpNow: Duration = .zero
	var tcpPollChanged = false
	/// Tests only: poll every TCP socket on each pass, as before quiet
	/// sockets were skipped, to check that skipping changes no output.
	var tcpPollsEverySocket = false
	/// Overlay addresses of peers currently on a direct underlay path.
	var directAddresses: Set<IPAddress> = []
	/// The slot a full scan last found for each connection's 4-tuple.
	var tcpFlowHints: [TCPFlowKey: Int] = [:]
	var nextUDPGeneration: UInt64 = 0
	/// Open catch-all TCP listeners; zero keeps their lookup off the miss path.
	var tcpCatchAllCount = 0
	/// Forwarded-UDP flow acceptors; empty except on a Tailcat exit node.
	var udpFlowAcceptors: [UDPFlowAcceptorState] = []
	var reassembly = IPv4Reassembly()
	// Rand::new(0).rand_u16(), used by the wrapper's default Interface Config.
	var nextFragmentID: UInt16 = 3

	package init(configuration: NetstackConfiguration) {
		precondition(configuration.addressCapacity >= (configuration.loopback ? 2 : 0))
		precondition(configuration.mtu >= 28)
		self.configuration = configuration
		if configuration.randomizesTCPSequences { tcpSequenceSecret = UInt64.random(in: .min ... .max) }
		if configuration.loopback { addresses = Self.loopbackAddresses }
	}

	package mutating func setAddresses(_ addresses: [IPAddress]) throws(NetstackError) {
		// Rust checks the resulting list after its update closure, including when
		// the closure records a partial-capacity failure.
		defer { precondition(self.addresses.allSatisfy { $0.stackUnicast || $0.stackUnspecified }) }
		// Netmap addresses arrive here unchecked: a multicast or broadcast
		// address from control is an error, not a trap. Rust panics.
		guard addresses.allSatisfy({ $0.stackUnicast || $0.stackUnspecified }) else { throw .unaddressable }
		// A connection whose local address leaves is reset on the next pass.
		for index in 0..<tcpSockets.count { tcpSockets[index].quiet = false }
		self.addresses.removeAll(keepingCapacity: true)
		for address in addresses {
			guard self.addresses.count < configuration.addressCapacity else { throw .bufferFull }
			self.addresses.append(address)
		}
		if configuration.loopback {
			for address in Self.loopbackAddresses {
				guard self.addresses.count < configuration.addressCapacity else { throw .bufferFull }
				self.addresses.append(address)
			}
		}
	}

	/// Replaces the Tailscale Service addresses, ignoring any that is not
	/// unicast. A connection whose Service address leaves is reset on the next
	/// pass, as for an interface address.
	package mutating func setServiceAddresses(_ services: [IPAddress: String]) {
		let services = services.filter { $0.key.stackUnicast && !addresses.contains($0.key) }
		guard services != serviceAddresses else { return }
		for index in 0..<tcpSockets.count { tcpSockets[index].quiet = false }
		serviceAddresses = services
	}

	private static var loopbackAddresses: [IPAddress] {
		[.v4([127, 0, 0, 1]), .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])]
	}

	package mutating func openRaw(
		ipv4: Bool,
		protocolNumber: UInt8
	) -> Int {
		for id in 0..<rawSockets.count where rawSockets[id].closed {
			rawSockets[id] = RawSocketState(
				ipv4: ipv4,
				protocolNumber: protocolNumber,
				configuration: configuration
			)
			return id
		}
		let id = rawSockets.count
		rawSockets.append(
			RawSocketState(ipv4: ipv4, protocolNumber: protocolNumber, configuration: configuration)
		)
		return id
	}

	package mutating func receiveRaw(
		_ id: Int,
		maximumLength: Int? = nil
	) throws(NetstackError) -> Packet? {
		guard id >= 0, id < rawSockets.count, !rawSockets[id].closed else { throw .invalidSocket }
		if let maximumLength, maximumLength <= 0 { throw .zeroBuffer }
		return rawSockets[id].take(maximumLength: maximumLength)
	}

	mutating func closeRaw(_ id: Int) throws(NetstackError) {
		guard id >= 0, id < rawSockets.count, !rawSockets[id].closed else { throw .invalidSocket }
		rawSockets[id].close()
	}

	mutating func expireFragments(at now: Duration) {
		// Checked here so unfragmented packets skip the call (netstack.udp4Echo64).
		if reassembly.activeCount > 0 { reassembly.expire(at: now) }
	}

	/// In-progress IPv4 datagrams.
	var fragmentReassemblyCount: Int { reassembly.activeCount }

	/// Consume a complete device packet. Malformed/unsupported traffic is discarded,
	/// matching the interface's packet-processing contract rather than throwing I/O errors.
	package mutating func process(
		_ packet: consuming Packet,
		now: Duration
	) -> UniqueArray<Packet> {
		expireFragments(at: now)
		tcpNow = now
		let bytes = packet.bytes
		guard let header = StackIPHeader(bytes) else { return UniqueArray() }
		let payload = bytes.extracting(header.payloadRange)
		if header.ipv4 {
			guard header.source.stackUnicast || header.source.stackUnspecified else {
				return UniqueArray()
			}
			if header.moreFragments || header.fragmentOffset != 0 {
				return processFragment(header, payload: payload, now: now)
			}
			return processIPv4(header, payload: payload)
		}
		guard header.source.stackUnicast else { return UniqueArray() }
		return processIPv6(header, payload: payload)
	}

	private mutating func processFragment(
		_ header: StackIPHeader,
		payload: Span<UInt8>,
		now: Duration
	) -> UniqueArray<Packet> {
		// N9: Linux and gVisor drop fragments that would reassemble past the largest
		// IPv4 datagram; smoltcp's alloc build grew its buffer to about 128 KiB.
		guard payload.count <= IPv4Reassembly.maximumPayload - header.fragmentOffset else {
			return UniqueArray()
		}
		let slot = reassembly.slot(for: IPv4FragmentKey(header), now: now)
		// Move the assembler out so its payload borrow does not overlap the
		// exclusive access to interface/raw-socket state while delivering it.
		var assembler = reassembly.takeAssembler(slot)
		if !header.moreFragments {
			do {
				try assembler.setTotalSize(header.fragmentOffset + payload.count)
			} catch {
				// smoltcp keeps the datagram and its first declaration; drop only this fragment.
				reassembly.restore(assembler, at: slot)
				return UniqueArray()
			}
		}
		assembler.add(payload, at: header.fragmentOffset)
		let result = assembler.withAssembled { payload in
			var header = header
			header.payloadRange = 0..<payload.count
			return processIPv4(header, payload: payload)
		}
		reassembly.restore(assembler, at: slot)
		if let result = consume result {
			reassembly.finish(slot)
			return result
		}
		return UniqueArray()
	}

	private mutating func rawFilter(
		_ header: StackIPHeader,
		payload: Span<UInt8>
	) -> Bool {
		var handled = false
		for i in 0..<rawSockets.count {
			if !rawSockets[i].closed, rawSockets[i].ipv4 == header.ipv4,
				rawSockets[i].protocolNumber == header.protocolNumber
			{
				handled = true
				rawSockets[i].receive(header, payload: payload)
			}
		}
		return handled
	}

	private mutating func processIPv4(
		_ header: StackIPHeader,
		payload: Span<UInt8>
	) -> UniqueArray<
		Packet
	> {
		// IPv4 raw delivery precedes destination filtering in the selected dependency.
		let raw = rawFilter(header, payload: payload)
		guard
			addresses.contains(header.destination) || header.destination.stackBroadcast
				|| header.destination == .v4([224, 0, 0, 1])
		else {
			if serviceAddresses[header.destination] != nil {
				return header.protocolNumber == 6
					? processTCP(header, payload: payload, raw: raw, service: true) : UniqueArray()
			}
			guard configuration.forwarding, header.destination.stackUnicast else { return UniqueArray() }
			return processForwarded(header, protocolNumber: header.protocolNumber, payload: payload)
		}
		return processProtocol(
			header,
			protocolNumber: header.protocolNumber,
			payload: payload,
			raw: raw
		)
	}

	private mutating func processIPv6(
		_ header: StackIPHeader,
		payload: Span<UInt8>
	) -> UniqueArray<
		Packet
	> {
		var offset = 0
		var protocolNumber = header.protocolNumber
		if protocolNumber == 0 {
			guard payload.count >= 8 else { return UniqueArray() }
			// RFC 8200 §4.3: Hdr Ext Len counts 8-byte units after the first eight.
			let length = (Int(payload[1]) + 1) * 8
			guard length <= payload.count else { return UniqueArray() }
			var index = 2
			var optionCount = 0
			var options: InlineArray<4, UInt8> = .init(repeating: 0)
			while index < length {
				let type = payload[index]
				let size: Int
				if type == 0 {
					size = 1
				} else {
					guard index + 1 < length else { return UniqueArray() }
					size = Int(payload[index + 1]) + 2
				}
				guard size <= length - index else { return UniqueArray() }
				if type == 5, size != 4 { return UniqueArray() }
				// The reference parses a fifth option before the fixed-capacity push
				// fails, then stops parsing. Its first four options remain actionable.
				if optionCount == 4 { break }
				options[optionCount] = type
				optionCount += 1
				index += size
			}
			for optionIndex in 0..<optionCount {
				let type = options[optionIndex]
				if type != 0, type != 1, type != 5 {
					// RFC 8200 §4.2: the top two bits select the action for an unrecognized option.
					switch type >> 6 {
					case 1: return UniqueArray()
					case 2: return icmpError(header, payload: payload, type: 4, code: 2, pointer: 40)
					case 3:
						return header.destination.stackMulticast
							? UniqueArray() : icmpError(header, payload: payload, type: 4, code: 2, pointer: 40)
					default: break
					}
				}
			}
			offset = length
			protocolNumber = payload[0]
		}
		guard
			addresses.contains(header.destination) || header.destination.stackLoopbackV6
				|| Self.hasMulticastV6(header.destination, addresses: addresses)
		else {
			if serviceAddresses[header.destination] != nil {
				guard protocolNumber == 6 else { return UniqueArray() }
				return processTCP(header, payload: payload.extracting(offset...), raw: false, service: true)
			}
			guard configuration.forwarding, header.destination.stackUnicast else { return UniqueArray() }
			return processForwarded(header, protocolNumber: protocolNumber, payload: payload.extracting(offset...))
		}
		let payload = payload.extracting(offset...)
		let raw = rawFilter(header, payload: payload)
		return processProtocol(header, protocolNumber: protocolNumber, payload: payload, raw: raw)
	}

	/// Static over the address list so each IPv6 packet does not copy the interface.
	private static func hasMulticastV6(
		_ destination: IPAddress,
		addresses: [IPAddress]
	) -> Bool {
		if destination == .v6([0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) { return true }
		// Preserve smoltcp 0.14.0's actual two-byte comparison, including its limits.
		return addresses.contains {
			!$0.isIPv4 && !$0.stackLoopbackV6 && $0[14] == destination[14] && $0[15] == destination[15]
		}
	}

	private mutating func processProtocol(
		_ header: StackIPHeader,
		protocolNumber: UInt8,
		payload: Span<UInt8>,
		raw: Bool
	) -> UniqueArray<Packet> {
		switch protocolNumber {
		case 1 where header.ipv4, 58 where !header.ipv4:
			// The selected feature graph does not enable auto-icmp-echo-reply, and the
			// wrapper exposes no separate ICMP socket factory. Raw delivery already ran.
			return UniqueArray()
		case 17:
			guard let udp = try? UDPHeaderView(payload), udp.destinationPort != 0,
				udp.length >= 8, Int(udp.length) <= payload.count
			else { return UniqueArray() }
			let bytes = payload.extracting(..<Int(udp.length))
			guard
				(header.ipv4 && udp.checksum == 0)
					|| header.transportChecksum(bytes, protocolNumber: 17) == 0
			else { return UniqueArray() }
			if deliverUDP(
				header,
				sourcePort: udp.sourcePort,
				destinationPort: udp.destinationPort,
				payload: bytes.extracting(8...)
			) {
				return UniqueArray()
			}
			guard !raw else { return UniqueArray() }
			// Port unreachable: ICMPv4 3/3, ICMPv6 1/4.
			return icmpError(
				header,
				payload: payload,
				type: header.ipv4 ? 3 : 1,
				code: header.ipv4 ? 3 : 4
			)
		case 6:
			return processTCP(header, payload: payload, raw: raw)
		default:
			guard !raw else { return UniqueArray() }
			// ICMPv4 3/2 protocol unreachable; ICMPv6 4/1 unrecognized Next Header.
			return icmpError(
				header,
				payload: payload,
				type: header.ipv4 ? 3 : 4,
				code: header.ipv4 ? 2 : 1,
				pointer: header.ipv4 ? 0 : 40
			)
		}
	}

	/// A packet for a destination that is not one of this stack's addresses
	/// (``NetstackConfiguration/forwarding``): TCP reaches a catch-all listener
	/// or gets a reset, UDP reaches its flow or a flow acceptor, and nothing else
	/// is answered. No ICMP error is sent from an address this stack does not own.
	private mutating func processForwarded(
		_ header: StackIPHeader,
		protocolNumber: UInt8,
		payload: Span<UInt8>
	) -> UniqueArray<Packet> {
		switch protocolNumber {
		case 6:
			return processTCP(header, payload: payload, raw: false)
		case 17:
			guard let udp = try? UDPHeaderView(payload), udp.destinationPort != 0,
				udp.length >= 8, Int(udp.length) <= payload.count
			else { return UniqueArray() }
			let bytes = payload.extracting(..<Int(udp.length))
			guard header.transportChecksum(bytes, protocolNumber: 17) == 0 || (header.ipv4 && udp.checksum == 0) else {
				return UniqueArray()
			}
			deliverForwardedUDP(
				header,
				sourcePort: udp.sourcePort,
				destinationPort: udp.destinationPort,
				payload: bytes.extracting(8...)
			)
			return UniqueArray()
		default:
			return UniqueArray()
		}
	}

	private mutating func icmpError(
		_ header: StackIPHeader,
		payload: Span<UInt8>,
		type: UInt8,
		code: UInt8,
		pointer: UInt32 = 0
	) -> UniqueArray<Packet> {
		if header.ipv4, !header.source.stackUnicast || !header.destination.stackUnicast {
			return UniqueArray()
		}
		// Fit the error in the minimum MTU (576 for IPv4, 1280 for IPv6), as smoltcp does.
		let maximum = (header.ipv4 ? 576 : 1280) - 2 * header.headerLength - 8
		let quoted = header.encode(
			payload.extracting(..<min(maximum, payload.count)),
			claimedPayloadLength: header.payloadRange.count
		)
		var body = UniqueArray<UInt8>(capacity: quoted.count + 8)
		body.edit { output in
			output.append(type)
			output.append(code)
			output.append(repeating: 0, count: 2)
			for shift in [24, 16, 8, 0] { output.append(UInt8(truncatingIfNeeded: pointer >> shift)) }
		}
		body.append(copying: quoted.span)
		let source =
			header.destination.stackUnicast
			? header.destination : Self.sourceIPv6(for: header.source, addresses: addresses)
		let reply = StackIPHeader(
			source: source,
			destination: header.source,
			protocolNumber: header.ipv4 ? 1 : 58
		)
		let checksum: UInt16
		if header.ipv4 {
			var sum = Sum16BitWords()
			sum.add(body.span)
			checksum = sum.onesComplement
		} else {
			checksum = reply.transportChecksum(body.span, protocolNumber: 58)
		}
		body[2] = UInt8(checksum >> 8)
		body[3] = UInt8(truncatingIfNeeded: checksum)
		return dispatch(reply, payload: body.span)
	}

	func sourceIPv6(for destination: IPAddress) -> IPAddress {
		Self.sourceIPv6(for: destination, addresses: addresses)
	}

	/// Static over the address list so ICMPv6 errors do not copy the interface.
	static func sourceIPv6(
		for destination: IPAddress,
		addresses: [IPAddress]
	) -> IPAddress {
		precondition(!destination.stackUnspecified)
		let ipv6 = addresses.filter { !$0.isIPv4 }
		guard !destination.stackLoopbackV6, var candidate = ipv6.first else {
			return .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
		}
		for address in ipv6 where address.stackUnicast {
			if destination.stackLinkLocalV6, !address.stackLinkLocalV6 { continue }
			if candidate != destination, address == destination { candidate = address }
			if candidate.stackScope < address.stackScope {
				if candidate.stackScope < destination.stackScope { candidate = address }
			} else if address.stackScope > destination.stackScope {
				candidate = address
			}
			if candidate.stackCommonPrefix(destination) < address.stackCommonPrefix(destination) {
				candidate = address
			}
		}
		return candidate
	}
}
