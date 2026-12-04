// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go wgengine/filter runIn4/runIn6 reply rules, tailscale.com v1.104.5 (78838476328d).
import BART
import Compatibility
import PacketFilter
import Testing
import Transport

@testable import Dataplane

/// An IPv4 or IPv6 packet with the given protocol and transport header. Checksums stay zero:
/// inspection does not validate them.
func transportPacket(
	_ proto: UInt8,
	from source: IPAddress,
	to destination: IPAddress,
	transport: [UInt8]
) -> [UInt8] {
	let ipv6 = if case .v6 = source { true } else { false }
	var bytes = [UInt8](repeating: 0, count: ipv6 ? 40 : 20)
	if ipv6 {
		bytes[0] = 0x60
		bytes[4] = UInt8(transport.count >> 8)
		bytes[5] = UInt8(truncatingIfNeeded: transport.count)
		bytes[6] = proto
		bytes[7] = 64
	} else {
		bytes[0] = 0x45
		bytes[2] = UInt8((20 + transport.count) >> 8)
		bytes[3] = UInt8(truncatingIfNeeded: 20 + transport.count)
		bytes[8] = 64
		bytes[9] = proto
	}
	let offset = ipv6 ? 8 : 12
	let width = ipv6 ? 16 : 4
	for index in 0..<width {
		bytes[offset + index] = source[index]
		bytes[offset + width + index] = destination[index]
	}
	return bytes + transport
}

func tcpHeader(sourcePort: UInt16 = 40000, destinationPort: UInt16, flags: UInt8) -> [UInt8] {
	var header = [UInt8](repeating: 0, count: 20)
	header[0] = UInt8(sourcePort >> 8)
	header[1] = UInt8(truncatingIfNeeded: sourcePort)
	header[2] = UInt8(destinationPort >> 8)
	header[3] = UInt8(truncatingIfNeeded: destinationPort)
	header[12] = 5 << 4
	header[13] = flags
	return header
}

func icmpHeader(type: UInt8, code: UInt8 = 0) -> [UInt8] {
	[type, code] + [UInt8](repeating: 0, count: 6)
}

/// Dotted IPv4 or `::`-compressed IPv6 text, for readable test tables.
func ip(_ text: String) -> IPAddress {
	if !text.contains(":") {
		let parts = text.split(separator: ".").map { UInt8($0)! }
		return .v4([parts[0], parts[1], parts[2], parts[3]])
	}
	let halves = text.split(separator: "::", omittingEmptySubsequences: false).map {
		$0.split(separator: ":").map { UInt16($0, radix: 16)! }
	}
	let groups =
		halves.count == 1
		? halves[0]
		: halves[0] + [UInt16](repeating: 0, count: 8 - halves[0].count - halves[1].count) + halves[1]
	return .v6(
		InlineArray { index in
			let group = groups[index / 2]
			return index % 2 == 0 ? UInt8(group >> 8) : UInt8(truncatingIfNeeded: group)
		}
	)
}

func prefix(_ text: String) -> IPPrefix {
	let parts = text.split(separator: "/")
	let address = ip(String(parts[0]))
	let length = parts.count == 2 ? UInt8(parts[1])! : UInt8(address.byteCount * 8)
	return IPPrefix(address, length: length)
}

private let tcpSYN: UInt8 = 0x02
private let tcpACK: UInt8 = 0x10

/// `filter_test.go` newFilter: its TCP grants, destination prefixes and `localNets`. The
/// capability, SCTP and protocol-116 grants are omitted with their cases (see the suite).
struct GoFilterPair: ~Copyable {
	var pair: DataplanePair

	init() throws {
		pair = try DataplanePair()
		let grants: [([String], [(String, UInt16, UInt16)])] = [
			(["8.1.1.1", "8.2.2.2"], [("1.2.3.4", 22, 22), ("5.6.7.8", 23, 24)]),
			(["8.1.1.1", "8.2.2.2"], [("5.6.7.8", 27, 28)]),
			(["2.2.2.2"], [("8.1.1.1", 22, 22)]),
			(["0.0.0.0/0"], [("100.122.98.50", 0, 65535)]),
			(["0.0.0.0/0"], [("0.0.0.0/0", 443, 443)]),
			(["153.1.1.1", "153.1.1.2", "153.3.3.3"], [("1.2.3.4", 999, 999)]),
			(["::1", "::2"], [("2001::1", 22, 22), ("2001::2", 22, 22)]),
			(["::/0"], [("::/0", 443, 443)]),
		]
		pair.b.filter.insert(
			"go",
			rules: grants.map { sources, destinations in
				Rule(
					src: SrcMatch(pfxs: sources.map(prefix)),
					protos: [.tcp, .udp, .icmp, .icmpv6],
					dst: destinations.map {
						DstMatch(ports: PortRange(first: $0.1, last: $0.2), ips: [prefix($0.0)])
					}
				)
			}
		)
		var local = Table<InboundOverlayRouter.Action>()
		for net in [
			"100.122.98.50", "1.2.3.4", "5.6.7.8", "102.102.102.102", "119.119.119.119", "8.1.0.0/16", "2001::/16",
		] {
			local.insert(prefix(net), .toOverlay(OverlayTransportID(4)))
		}
		pair.b.inboundOverlay.replaceRoutes(local)
		pair.b.sourceOwners.insert(prefix("0.0.0.0/0"), Transport::PeerID(1))
		pair.b.sourceOwners.insert(prefix("::/0"), Transport::PeerID(1))
	}

	var established = false

	/// Whether `b` delivers `packet` sent through the authenticated tunnel from `a`.
	mutating func delivers(_ packet: [UInt8]) throws -> Bool {
		guard established else {
			established = true
			return try pair.exchange([packet]).toLocal.contents() == [OverlayTransportID(4): [packet]]
		}
		var sent = pair.a.processOutbound(packets([packet]), unixTime: .seconds(5))
		let received = pair.b.processInbound(
			DataplanePair.flatten(Swift::exchange(&sent.toPeers, with: PacketBatches())),
			from: pair.origin,
			unixTime: .seconds(6)
		)
		return received.toLocal.contents() == [OverlayTransportID(4): [packet]]
	}
}

@Suite("Go filter reply admission (DP3)")
struct ReplyAdmissionTests {
	/// `TestFilter`'s TCP cases. Go builds them as bare SYNs, which still need a grant; the
	/// same segment with only ACK set is a reply and needs only a local destination.
	/// Omitted: the ICMP echo cases (Go's "icmp ok" admits any ICMP to an address with an
	/// open port; Rust and Swift match ICMP against port 0), capability grants (the
	/// dataplane passes no capabilities, as in Rust), and the SCTP and unknown-protocol
	/// grants, which Swift's inspection reports as port 0.
	@Test(
		"TestFilter: SYNs need a grant, other segments a local destination",
		arguments: [
			(true, "8.1.1.1", "1.2.3.4", UInt16(22)),
			(false, "8.1.1.1", "1.2.3.4", 0),
			(false, "8.1.1.1", "1.2.3.4", 21),
			(true, "8.2.2.2", "1.2.3.4", 22),
			(false, "8.2.2.2", "1.2.3.4", 23),
			(false, "8.3.3.3", "1.2.3.4", 22),
			(true, "8.1.1.1", "5.6.7.8", 23),
			(true, "8.1.1.1", "5.6.7.8", 24),
			(false, "8.1.1.3", "5.6.7.8", 24),
			(false, "8.1.1.1", "5.6.7.8", 22),
			(true, "17.34.51.68", "8.1.34.51", 443),
			(false, "17.34.51.68", "8.1.34.51", 444),
			(true, "17.34.51.68", "100.122.98.50", 999),
			(true, "17.34.51.68", "100.122.98.50", 0),
			(true, "::1", "2001::1", 22),
			(true, "::2", "2001::1", 22),
			(true, "::2", "2001::2", 22),
			(false, "::1", "2001::1", 23),
			(false, "::1", "2001::3", 22),
			(false, "::3", "2001::1", 22),
			(true, "::1", "2001::1", 443),
			(false, "::1", "2001::1", 444),
		]
	)
	func goTable(granted: Bool, source: String, destination: String, port: UInt16) throws {
		var go = try GoFilterPair()
		let packet = { (flags: UInt8) in
			transportPacket(
				6,
				from: ip(source),
				to: ip(destination),
				transport: tcpHeader(destinationPort: port, flags: flags)
			)
		}
		#expect(try go.delivers(packet(tcpSYN)) == granted)
		#expect(try go.delivers(packet(tcpACK)))
	}

	@Test(
		"TestFilter: destinations outside localNets drop even with a grant or as replies",
		arguments: [("8.1.1.1", "16.32.48.64"), ("1::", "2602::1")]
	)
	func notLocal(source: String, destination: String) throws {
		var go = try GoFilterPair()
		for flags in [tcpSYN, tcpACK] {
			let header = tcpHeader(destinationPort: 443, flags: flags)
			#expect(try !go.delivers(transportPacket(6, from: ip(source), to: ip(destination), transport: header)))
		}
	}

	/// `IsTCPSyn` is `flags & (SYN|ACK) == SYN`: other flags do not change the class.
	@Test(
		"Only segments with SYN set and ACK clear need a grant",
		arguments: [
			(UInt8(0x02), false), (0x03, false), (0x06, false), (0x0a, false), (0xc2, false),
			(0x12, true), (0x10, true), (0x04, true), (0x14, true), (0x01, true), (0x11, true),
			(0x18, true), (0x00, true),
		]
	)
	func tcpFlags(flags: UInt8, admitted: Bool) throws {
		for (source, destination) in [("17.34.51.68", "1.2.3.4"), ("2002::1", "2001::9")] {
			var go = try GoFilterPair()
			let header = tcpHeader(destinationPort: 50000, flags: flags)
			#expect(
				try go.delivers(transportPacket(6, from: ip(source), to: ip(destination), transport: header))
					== admitted
			)
		}
	}

	/// `IsEchoResponse` requires code 0; `IsError` accepts any code.
	@Test(
		"ICMP echo replies and errors need no grant; other ICMP does",
		arguments: [
			(false, UInt8(0), UInt8(0), true), (false, 0, 1, false), (false, 3, 0, true), (false, 3, 4, true),
			(false, 11, 0, true), (false, 12, 0, true), (false, 8, 0, false), (false, 5, 0, false),
			(false, 13, 0, false), (true, 129, 0, true), (true, 129, 1, false), (true, 1, 0, true),
			(true, 2, 0, true), (true, 3, 1, true), (true, 4, 0, true), (true, 128, 0, false),
			(true, 135, 0, false), (true, 0, 0, false),
		]
	)
	func icmp(ipv6: Bool, type: UInt8, code: UInt8, admitted: Bool) throws {
		var go = try GoFilterPair()
		let source = ip(ipv6 ? "2002::1" : "17.34.51.68")
		let destination = ip(ipv6 ? "2001::9" : "1.2.3.4")
		// Inspection requires a 20-byte timestamp message.
		let header =
			type == 13
			? icmpHeader(type: type, code: code) + [UInt8](repeating: 0, count: 12) : icmpHeader(type: type, code: code)
		let packet = transportPacket(ipv6 ? 58 : 1, from: source, to: destination, transport: header)
		#expect(try go.delivers(packet) == admitted)
	}

	@Test("ICMP of the other family is not a reply")
	func icmpFamilies() throws {
		var go = try GoFilterPair()
		// ICMPv6 echo reply inside IPv4, and ICMPv4 echo reply inside IPv6.
		#expect(
			try !go.delivers(
				transportPacket(58, from: ip("17.34.51.68"), to: ip("1.2.3.4"), transport: icmpHeader(type: 129))
			)
		)
		#expect(
			try !go.delivers(transportPacket(1, from: ip("2002::1"), to: ip("2001::9"), transport: icmpHeader(type: 0)))
		)
	}

	@Test("Reply admission keeps source ownership")
	func sourceOwnership() throws {
		var go = try GoFilterPair()
		go.pair.b.sourceOwners.insert(prefix("17.0.0.0/8"), Transport::PeerID(2))
		let header = tcpHeader(destinationPort: 50000, flags: tcpACK)
		#expect(try !go.delivers(transportPacket(6, from: ip("17.34.51.68"), to: ip("1.2.3.4"), transport: header)))
		#expect(
			try !go.delivers(
				transportPacket(1, from: ip("17.34.51.68"), to: ip("1.2.3.4"), transport: icmpHeader(type: 0))
			)
		)
	}

	/// Fragments carry no inspected transport header, so they are filtered as before (port 0).
	@Test("A fragmented TCP segment is not a reply")
	func fragment() throws {
		var go = try GoFilterPair()
		var packet = transportPacket(
			6,
			from: ip("17.34.51.68"),
			to: ip("1.2.3.4"),
			transport: tcpHeader(destinationPort: 50000, flags: tcpACK)
		)
		packet[6] = 0x20
		#expect(try !go.delivers(packet))
	}

	@Test("Inspection reports the reply class")
	func inspection() {
		let source = ip("17.34.51.68")
		let destination = ip("1.2.3.4")
		let reply = transportPacket(
			6,
			from: source,
			to: destination,
			transport: tcpHeader(destinationPort: 9, flags: tcpACK)
		)
		let syn = transportPacket(
			6,
			from: source,
			to: destination,
			transport: tcpHeader(destinationPort: 9, flags: tcpSYN)
		)
		let udp = transportPacket(17, from: source, to: destination, transport: [0, 1, 0, 9, 0, 8, 0, 0])
		#expect(PacketInspection.inspect(reply.span)?.isReply == true)
		#expect(PacketInspection.inspect(syn.span)?.isReply == false)
		#expect(PacketInspection.inspect(udp.span)?.isReply == false)
	}
}

// Go net/flowtrack TestCache and wgengine/filter TestUDPState, tailscale.com v1.104.5 (78838476328d).
@Suite("Go filter UDP reply flows (DP4)")
struct ReplyFlowTests {
	private func flow(
		_ source: String,
		_ sourcePort: UInt16,
		_ destination: String,
		_ destinationPort: UInt16
	) -> ReplyFlows.Flow {
		ReplyFlows.Flow(
			source: ip(source),
			sourcePort: sourcePort,
			destination: ip(destination),
			destinationPort: destinationPort
		)
	}

	/// `TestCache` without its `Remove` steps (nothing removes flows) or values (flows carry none).
	@Test("TestCache: a full table evicts its least recently used flow")
	func cache() {
		var flows = ReplyFlows(capacity: 2)
		let k1 = flow("1.1.1.1", 1, "1.1.1.1", 1)
		let k2 = flow("1.1.1.1", 1, "2.2.2.2", 2)
		let k3 = flow("1.1.1.1", 1, "3.3.3.3", 3)
		let k4 = flow("1.1.1.1", 1, "4.4.4.4", 4)
		var counts = [flows.count]
		var hits = [flows.admits(k4)]
		flows.record(k1)
		counts.append(flows.count)
		flows.record(k2)
		counts.append(flows.count)
		flows.record(k3)
		counts.append(flows.count)
		#expect(counts == [0, 1, 2, 2])
		hits += [flows.admits(k1), flows.admits(k3), flows.admits(k2)]
		// k2's admission made k3 the oldest.
		flows.record(k4)
		hits += [flows.admits(k3), flows.admits(k2), flows.admits(k4)]
		// Recording a present flow promotes it without growing the table.
		flows.record(k2)
		flows.record(k1)
		let count = flows.count
		#expect(count == 2)
		hits += [flows.admits(k4), flows.admits(k2), flows.admits(k1)]
		#expect(hits == [false, false, true, true, false, true, true, false, true, true])
	}

	@Test("Go's 512-flow capacity, with eviction order kept across many replacements")
	func capacity() {
		var flows = ReplyFlows()
		let capacity = flows.capacity
		#expect(capacity == 512)
		let all = (0..<2048).map { flow("10.0.\($0 / 256).\($0 % 256)", 53, "100.64.0.1", UInt16(40000 + $0 % 1000)) }
		for key in all[..<512] { flows.record(key) }
		var hits = [flows.admits(all[0])]
		flows.record(all[512])
		// all[1] was the oldest once all[0] was promoted.
		hits += [flows.admits(all[1]), flows.admits(all[0]), flows.admits(all[512])]
		#expect(hits == [true, false, true, true])
		for key in all[513...] { flows.record(key) }
		let count = flows.count
		#expect(count == 512)
		var evicted = 0
		var kept = 0
		for (index, key) in all.enumerated() where flows.admits(key) {
			if index < 1536 { evicted += 1 } else { kept += 1 }
		}
		#expect(evicted == 0 && kept == 512)
	}

	@Test("Different ports or addresses are different flows")
	func tuple() {
		var flows = ReplyFlows()
		flows.record(flow("1.2.3.4", 53, "100.64.0.1", 40000))
		let hits = [
			flows.admits(flow("1.2.3.4", 53, "100.64.0.1", 40000)),
			flows.admits(flow("1.2.3.4", 54, "100.64.0.1", 40000)),
			flows.admits(flow("1.2.3.4", 53, "100.64.0.1", 40001)),
			flows.admits(flow("1.2.3.5", 53, "100.64.0.1", 40000)),
			flows.admits(flow("100.64.0.1", 40000, "1.2.3.4", 53)),
			flows.admits(flow("::ffff:102:304", 53, "::ffff:6440:1", 40000)),
		]
		#expect(hits == [true, false, false, false, false, false])
	}

	/// `TestUDPState`: an unsolicited datagram is dropped; once this node sends the reverse
	/// flow, the same datagram is admitted.
	@Test(
		"TestUDPState: sending a flow admits its replies",
		arguments: [
			("119.119.119.119", "102.102.102.102"), ("2001::2", "2001::1"),
		]
	)
	func udpState(remote: String, local: String) throws {
		var go = try GoFilterPair()
		var routes = Table<OutboundOverlayRouter.Action>()
		routes.insert(prefix("0.0.0.0/0"), .wireguard(Transport::PeerID(1)))
		routes.insert(prefix("::/0"), .wireguard(Transport::PeerID(1)))
		go.pair.b.outboundOverlay.replaceRoutes(routes)
		let incoming = transportPacket(17, from: ip(remote), to: ip(local), transport: udpHeader(4242, 4343))
		#expect(try !go.delivers(incoming))
		_ = go.pair.b.processOutbound(
			packets([transportPacket(17, from: ip(local), to: ip(remote), transport: udpHeader(4343, 4242))]),
			unixTime: .seconds(9)
		)
		#expect(try go.delivers(incoming))
		// Another port on the same peer is still unsolicited.
		#expect(
			try !go.delivers(transportPacket(17, from: ip(remote), to: ip(local), transport: udpHeader(4242, 4344)))
		)
		// The flow admits UDP only.
		let tcp = tcpHeader(sourcePort: 4242, destinationPort: 4343, flags: 0x02)
		#expect(try !go.delivers(transportPacket(6, from: ip(remote), to: ip(local), transport: tcp)))
	}

	@Test("Fragments record and match no flow")
	func fragments() throws {
		var go = try GoFilterPair()
		var routes = Table<OutboundOverlayRouter.Action>()
		routes.insert(prefix("0.0.0.0/0"), .wireguard(Transport::PeerID(1)))
		go.pair.b.outboundOverlay.replaceRoutes(routes)
		var outgoing = transportPacket(
			17,
			from: ip("102.102.102.102"),
			to: ip("119.119.119.119"),
			transport: udpHeader(4343, 4242)
		)
		outgoing[6] = 0x20
		_ = go.pair.b.processOutbound(packets([outgoing]), unixTime: .seconds(9))
		let count = go.pair.b.replyFlows.count
		#expect(count == 0)
	}
}

func udpHeader(_ sourcePort: UInt16, _ destinationPort: UInt16, payload: [UInt8] = [7]) -> [UInt8] {
	let length = 8 + payload.count
	return [
		UInt8(sourcePort >> 8), UInt8(truncatingIfNeeded: sourcePort),
		UInt8(destinationPort >> 8), UInt8(truncatingIfNeeded: destinationPort),
		UInt8(length >> 8), UInt8(truncatingIfNeeded: length), 0, 0,
	] + payload
}
