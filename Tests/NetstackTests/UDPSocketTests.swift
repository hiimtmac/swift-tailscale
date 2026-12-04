// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported wrapper tests at 0d41a6ff725c; dependency inputs are smoltcp 0.14.0
// Tests exercise our integration, not dependency suites.
import BART
import Compatibility
import Testing
import Tunnel
import Wire

@testable import Netstack

@Suite("ts_netstack_smoltcp::tests")
struct UDPSocketTests {
	@Test("udp::udp_by_steps")
	func bySteps() throws {
		var configuration = NetstackConfiguration()
		configuration.loopback = true
		var stack = StackInterface(configuration: configuration)
		let endpoint = UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1000)
		let handle = try stack.bindUDP(endpoint)
		#expect(try stack.localUDP(handle) == endpoint)
		#expect(try stack.sendUDP(handle, to: endpoint, payload: Array("hello".utf8).span))
		var packets = stack.pollUDP()
		#expect(packets.count == 1)
		_ = stack.process(Packet.take(from: &packets[0]), now: .zero)
		let received = try stack.receiveUDP(handle)
		guard let received = consume received else {
			Issue.record("Missing datagram")
			return
		}
		#expect(received.remote == endpoint)
		#expect(received.truncatedLength == nil)
		#expect(received.payload.udpBytes() == Array("hello".utf8))
		let remote = UDPEndpoint(address: .v4([1, 2, 3, 4]), port: 53)
		#expect(try stack.sendUDP(handle, to: remote, payload: Array("hello".utf8).span))
		let output = stack.pollUDP()
		#expect(output.count == 1)
		let header = StackIPHeader(output[0].udpBytes().span)
		#expect(header?.destination == remote.address)
	}

	@Test("wrong_ip_version::mismatched_ips_udp")
	func mismatchedIPs() throws {
		var stack = StackInterface(configuration: .init())
		let v4 = UDPEndpoint(address: .v4([1, 2, 3, 4]), port: 5678)
		let v6 = UDPEndpoint(
			address: .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34]),
			port: 5678
		)
		let first = try stack.bindUDP(v4)
		let second = try stack.bindUDP(v6)
		for (handle, destination) in [(first, v6), (second, v4)] {
			do {
				_ = try stack.sendUDP(handle, to: destination, payload: Array("hi".utf8).span)
				Issue.record("Expected wrong IP version")
			} catch {
				#expect(error == .wrongIPVersion)
			}
		}
	}
}

@Suite("smoltcp::socket::udp::test (wrapper integration)")
struct UDPCoreTests {
	let local = UDPEndpoint(address: .v4([192, 168, 1, 1]), port: 53)
	let remote = UDPEndpoint(address: .v4([192, 168, 1, 2]), port: 49500)

	@Test("test_bind_unaddressable")
	func zeroPort() {
		var stack = StackInterface(configuration: .init())
		do {
			_ = try stack.bindUDP(.init(address: local.address, port: 0))
			Issue.record("Pinned wrapper does not allocate ephemeral ports")
		} catch {
			#expect(error == .unaddressable)
		}
	}

	@Test("test_send_unaddressable")
	func unaddressable() throws {
		var stack = StackInterface(configuration: .init())
		let handle = try stack.bindUDP(local)
		for endpoint in [
			UDPEndpoint(address: .v4([0, 0, 0, 0]), port: remote.port),
			.init(address: remote.address, port: 0),
		] {
			do {
				_ = try stack.sendUDP(handle, to: endpoint, payload: Array("abcdef".utf8).span)
				Issue.record("Expected unaddressable")
			} catch {
				#expect(error == .unaddressable)
			}
		}
		#expect(try stack.sendUDP(handle, to: remote, payload: Array("abcdef".utf8).span))
	}

	@Test("test_send_dispatch/ip")
	func dispatch() throws {
		var config = NetstackConfiguration()
		config.udpBufferSize = 16
		config.udpMessageCount = 1
		var stack = StackInterface(configuration: config)
		let handle = try stack.bindUDP(local)
		#expect(stack.pollUDP().count == 0)
		#expect(try stack.sendUDP(handle, to: remote, payload: Array("abcdef".utf8).span))
		#expect(try !stack.sendUDP(handle, to: remote, payload: Array("123456".utf8).span))
		let output = stack.pollUDP()
		#expect(output.count == 1)
		#expect(
			output[0].udpBytes()
				== Packet.udpPacket(from: local, to: remote, bytes: Array("abcdef".utf8)).udpBytes()
		)
		#expect(try stack.sendUDP(handle, to: remote, payload: Array("123456".utf8).span))
	}

	@Test("test_recv_process/ip")
	func receive() throws {
		var config = NetstackConfiguration()
		config.udpBufferSize = 16
		config.udpMessageCount = 1
		var stack = StackInterface(configuration: config)
		try stack.setAddresses([local.address])
		let handle = try stack.bindUDP(local)
		if try (stack.receiveUDP(handle)) != nil { Issue.record("Expected empty") }
		for bytes in [Array("abcdef".utf8), Array("123456".utf8)] {
			#expect(
				stack.process(Packet.udpPacket(from: remote, to: local, bytes: bytes), now: .zero).count == 0
			)
		}
		guard let received = try stack.receiveUDP(handle) else {
			Issue.record("Missing datagram")
			return
		}
		#expect(received.remote == remote)
		#expect(received.payload.udpBytes() == Array("abcdef".utf8))
		if try (stack.receiveUDP(handle)) != nil { Issue.record("Full receive buffer must drop") }
	}

	@Test("test_send_large_packet (wrapper reports big_packet)")
	func large() throws {
		var config = NetstackConfiguration()
		config.udpBufferSize = 64
		config.udpMessageCount = 4
		var stack = StackInterface(configuration: config)
		let handle = try stack.bindUDP(local)
		let bytes = Array("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdefx".utf8)
		do {
			_ = try stack.sendUDP(handle, to: remote, payload: bytes.span)
			Issue.record("Expected packet too large")
		} catch {
			#expect(error == .packetTooLarge)
		}
		#expect(try stack.sendUDP(handle, to: remote, payload: bytes.span.extracting(..<64)))
	}

	@Test("test_process_empty_payload/ip")
	func empty() throws {
		var config = NetstackConfiguration()
		config.udpBufferSize = 0
		config.udpMessageCount = 1
		var stack = StackInterface(configuration: config)
		try stack.setAddresses([local.address])
		let handle = try stack.bindUDP(local)
		_ = stack.process(Packet.udpPacket(from: remote, to: local, bytes: []), now: .zero)
		guard let received = try stack.receiveUDP(handle) else {
			Issue.record("Missing empty datagram")
			return
		}
		#expect(received.payload.count == 0)
		#expect(received.remote == remote)
		#expect(try stack.sendUDP(handle, to: remote, payload: Span()))
		#expect(stack.pollUDP().count == 1)
	}

	@Test("test_doesnt_accept_wrong_port/ip; test_doesnt_accept_wrong_ip/ip")
	func demultiplex() throws {
		var stack = StackInterface(configuration: .init())
		let other = UDPEndpoint(address: .v4([192, 168, 1, 3]), port: local.port)
		try stack.setAddresses([local.address, other.address])
		let handle = try stack.bindUDP(local)
		for endpoint in [other, UDPEndpoint(address: local.address, port: local.port + 1)] {
			#expect(
				stack.process(
					Packet.udpPacket(from: remote, to: endpoint, bytes: Array("abcdef".utf8)),
					now: .zero
				).count == 1
			)
			if try (stack.receiveUDP(handle)) != nil { Issue.record("Delivered to wrong socket") }
		}
	}

	@Test("test_closing (wrapper removes socket; stale identifiers cannot reach replacements)")
	func closing() throws {
		var stack = StackInterface(configuration: .init())
		let handle = try stack.bindUDP(local)
		try stack.closeUDP(handle)
		let replacement = try stack.bindUDP(local)
		#expect(replacement != handle)
		do {
			_ = try stack.localUDP(handle)
			Issue.record("Stale handle")
		} catch {
			#expect(error == .invalidSocket)
		}
		#expect(try stack.localUDP(replacement) == local)
	}
}

extension Packet {
	static func udpPacket(
		from source: UDPEndpoint,
		to destination: UDPEndpoint,
		bytes: [UInt8]
	) -> Packet {
		let ip: PacketIPHeader
		switch (source.address, destination.address) {
		case (.v4(let source), .v4(let destination)):
			ip = .ipv4(.init(source: source, destination: destination))
		case (.v6(let source), .v6(let destination)):
			ip = .ipv6(.init(source: source, destination: destination))
		default: preconditionFailure("Mixed families")
		}
		let builder = PacketBuilder(
			ip: ip,
			transport: .udp(sourcePort: source.port, destinationPort: destination.port)
		)
		var output = UniqueArray<UInt8>(capacity: bytes.count + 48)
		try! output.edit { try builder.write(payload: bytes.span, to: &$0) }
		return Packet(output.span)
	}

	func udpBytes() -> [UInt8] {
		let bytes = self.bytes
		return bytes.indices.map { bytes[$0] }
	}
}
