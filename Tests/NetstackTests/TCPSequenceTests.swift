// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Reference difference N15: RFC 6528 initial sequence numbers on
// the node; the default keeps the wrapper's deterministic stream.
import BART
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("N15 TCP initial sequence numbers")
struct TCPSequenceTests {
	static func firstSequence(_ configuration: NetstackConfiguration, now: Duration = .zero) throws -> UInt32 {
		var stack = try TCPSocketLifetimeTests.stack(tcpRemote.address, configuration)
		_ = stack.pollTCP(now: now)
		let handle = try stack.connectTCP(from: tcpRemote, to: TCPLivenessTests.server)
		let sequence = stack.tcpSockets[handle.index].connection.sendUnacknowledged
		return sequence
	}

	@Test("Two node stacks choose different sequence numbers for the same 4-tuple")
	func unpredictable() throws {
		var seen = Set<UInt32>()
		for _ in 0..<8 { try seen.insert(Self.firstSequence(.nodeRuntime)) }
		#expect(seen.count == 8)
	}

	@Test("The default configuration keeps the reference's reproducible stream")
	func deterministicByDefault() throws {
		#expect(try Self.firstSequence(NetstackConfiguration()) == Self.firstSequence(NetstackConfiguration()))
		#expect(!NetstackConfiguration().randomizesTCPSequences)
		#expect(NetstackConfiguration.nodeRuntime.randomizesTCPSequences)
	}

	@Test("A reused 4-tuple's sequence advances with the 4 µs clock")
	func clockAdvances() throws {
		var stack = try TCPSocketLifetimeTests.stack(tcpRemote.address)
		let first = try stack.connectTCP(from: tcpRemote, to: TCPLivenessTests.server)
		let a = stack.tcpSockets[first.index].connection.sendUnacknowledged
		stack.releaseTCP(first)
		_ = stack.pollTCP(now: .seconds(1))
		let second = try stack.connectTCP(from: tcpRemote, to: TCPLivenessTests.server)
		let b = stack.tcpSockets[second.index].connection.sendUnacknowledged
		// One second is 250,000 ticks of 4 µs.
		#expect(b &- a == 250_000)
	}

	@Test("Node connections still complete with random sequence numbers")
	func handshakes() throws {
		var pair = try TCPLivenessTests.established()
		#expect(try pair.client.tcpState(pair.connection) == .established)
		#expect(try pair.client.sendTCP(pair.connection, bytes: [1, 2, 3].span) == 3)
		tcpPump(&pair.client, &pair.server)
		#expect(try pair.server.receiveTCP(pair.accepted, maximumLength: nil).tcpReadBytes() == [1, 2, 3])
	}
}
