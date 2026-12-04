// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Reference difference N14, with its N6 corrections:
// Sources/Netstack/Netstack.docc/TCPStreams.md#N14-liveness-bounds.
import BART
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("N14 TCP liveness bounds")
struct TCPLivenessTests {
	static let server = TCPEndpoint(address: tcpLocal.address, port: 8000)

	struct Pair: ~Copyable {
		var client: StackInterface
		var server: StackInterface
		let connection: TCPHandle
		let accepted: TCPHandle
	}

	static func established(_ configuration: NetstackConfiguration = .nodeRuntime) throws -> Pair {
		var client = try TCPSocketLifetimeTests.stack(tcpRemote.address, configuration)
		var server = try TCPSocketLifetimeTests.stack(tcpLocal.address, configuration)
		let listener = try server.listenTCP(at: Self.server)
		let connection = try client.connectTCP(from: tcpRemote, to: Self.server)
		tcpPump(&client, &server)
		let accepted = try #require(try server.acceptTCP(listener))
		return Pair(client: client, server: server, connection: connection, accepted: accepted)
	}

	/// Polls `stack` alone at each of its deadlines, as if its peer vanished.
	/// Returns the time at which `done` held, or nil after `limit` polls.
	static func runAlone(
		_ stack: inout StackInterface,
		from start: Duration = .zero,
		limit: Int = 200,
		until done: (borrowing StackInterface) -> Bool
	) -> Duration? {
		var now = start
		// Send what is queued; unsent data sets no deadline of its own.
		_ = stack.pollTCP(now: now)
		for _ in 0..<limit {
			if done(stack) { return now }
			guard let deadline = stack.nextTCPDeadline else { return done(stack) ? now : nil }
			now = max(now, deadline)
			_ = stack.pollTCP(now: now)
		}
		return done(stack) ? now : nil
	}

	/// One exchange: the sender's output reaches the receiver and the
	/// receiver's prompt replies (after its delayed ACK) come back.
	static func exchange(
		_ sender: inout StackInterface,
		_ receiver: inout StackInterface,
		now: Duration
	) {
		var packets = sender.pollTCP(now: now)
		for index in 0..<packets.count {
			var immediate = receiver.process(Packet.take(from: &packets[index]), now: now)
			for reply in 0..<immediate.count {
				_ = sender.process(Packet.take(from: &immediate[reply]), now: now)
			}
		}
		let later = now + .seconds(1)
		var replies = receiver.pollTCP(now: later)
		for index in 0..<replies.count {
			_ = sender.process(Packet.take(from: &replies[index]), now: later)
		}
	}

	@Test("An owned connection whose peer vanished with data outstanding fails with timedOut")
	func vanishedWithData() throws {
		var pair = try Self.established()
		#expect(try pair.client.sendTCP(pair.connection, bytes: [UInt8](repeating: 7, count: 1000).span) == 1000)
		let connection = pair.connection
		let failed = Self.runAlone(&pair.client) { $0.tcpTimedOut(connection) }
		let at = try #require(failed, "the connection kept retransmitting")
		// Fifteen timeouts from a 200 ms floor doubling to the 60 s cap.
		#expect(at > .seconds(300) && at < .seconds(1200))
		#expect(throws: NetstackError.timedOut) { _ = try pair.client.sendTCP(connection, bytes: [1].span) }
		#expect(throws: NetstackError.timedOut) {
			_ = try pair.client.receiveTCP(connection, maximumLength: nil)
		}
	}

	@Test("smoltcp's default still retransmits an owned connection's data indefinitely")
	func unboundedByDefault() throws {
		var pair = try Self.established(NetstackConfiguration())
		_ = try pair.client.sendTCP(pair.connection, bytes: [1, 2, 3].span)
		let connection = pair.connection
		let failed = Self.runAlone(&pair.client, limit: 64) { $0.tcpTimedOut(connection) }
		#expect(failed == nil)
		#expect(try pair.client.tcpState(connection) == .established)
	}

	@Test("A connection attempt to a vanished peer fails after six SYN retransmissions")
	func vanishedConnect() throws {
		var client = try TCPSocketLifetimeTests.stack(tcpRemote.address)
		let connection = try client.connectTCP(from: tcpRemote, to: Self.server)
		var syns = 0
		var now = Duration.zero
		while !client.tcpTimedOut(connection), syns < 20 {
			syns += client.pollTCP(now: now).count
			now = client.nextTCPDeadline ?? now
		}
		let condition1 = client.tcpTimedOut(connection)
		#expect(condition1)
		// The first SYN and six retransmissions.
		#expect(syns == 7)
		#expect(try client.tcpState(connection) == .closed)
	}

	@Test("Forward progress restores the budget, for owned and released connections", arguments: [false, true])
	func progressRestores(released: Bool) throws {
		var pair = try Self.established()
		_ = try pair.client.sendTCP(pair.connection, bytes: [UInt8](repeating: 1, count: 60_000).span)
		if released { pair.client.releaseTCP(pair.connection) }
		var now = Duration.zero
		// Each round loses one retransmission, then delivers the next: 40 timeouts
		// in all, beyond both the 15-timeout owned and 8-timeout orphan budgets.
		for _ in 0..<20 {
			guard let lost = pair.client.nextTCPDeadline else { break }
			now = max(now, lost)
			_ = pair.client.pollTCP(now: now)
			guard let next = pair.client.nextTCPDeadline else { break }
			now = max(now, next)
			Self.exchange(&pair.client, &pair.server, now: now)
			now += .seconds(1)
		}
		let state = TCPSocketLifetimeTests.socketState(pair.client, remote: Self.server)
		#expect(state == .established || state == .finWait1)
		let condition2 = !pair.client.tcpTimedOut(pair.connection)
		#expect(condition2)
	}

	@Test("N13's resend after a path change spends no retry", arguments: [false, true])
	func pathChangeIsFree(released: Bool) throws {
		var pair = try Self.established()
		_ = try pair.client.sendTCP(pair.connection, bytes: [UInt8](repeating: 2, count: 4000).span)
		_ = pair.client.pollTCP(now: .zero)
		if released { pair.client.releaseTCP(pair.connection) }
		for _ in 0..<40 {
			pair.client.resetCongestion(toward: [Self.server.address], flightLost: true)
			_ = pair.client.pollTCP(now: .zero)
		}
		let state = TCPSocketLifetimeTests.socketState(pair.client, remote: Self.server)
		#expect(state == .established || state == .finWait1)
		for index in 0..<pair.client.tcpSockets.count
		where pair.client.tcpSockets[index].connection.remote == Self.server {
			let retries = pair.client.tcpSockets[index].connection.retransmissionRetries
			let limit = pair.client.tcpSockets[index].connection.retransmissionLimit
			let orphanRetries = pair.client.tcpSockets[index].connection.orphanRetries
			let orphanLimit = pair.client.tcpSockets[index].connection.orphanLimit
			#expect(retries == limit)
			#expect(orphanRetries == orphanLimit)
		}
	}

	/// The client's transmit ring holds data the server's full, unread receive
	/// ring cannot take, so the client probes a zero window.
	static func zeroWindow() throws -> Pair {
		var pair = try Self.established()
		// More than the 1 MiB send ring and 512 KiB receive ring together.
		let bytes = [UInt8](repeating: 3, count: 2 * 1024 * 1024)
		var offset = 0
		for round in 0..<400 {
			offset += try pair.client.sendTCP(pair.connection, bytes: bytes.span.extracting(offset...))
			tcpPump(&pair.client, &pair.server, now: .milliseconds(round * 10))
		}
		return pair
	}

	static func probing(_ stack: borrowing StackInterface) -> Bool {
		for index in 0..<stack.tcpSockets.count where stack.tcpSockets[index].connection.remote == server {
			return stack.tcpSockets[index].connection.probeAt != nil
		}
		return false
	}

	@Test("Unanswered zero-window probes fail an owned connection")
	func vanishedWhileProbing() throws {
		var pair = try Self.zeroWindow()
		let condition3 = Self.probing(pair.client)
		#expect(condition3)
		let connection = pair.connection
		let failed = Self.runAlone(&pair.client, from: .seconds(3)) { $0.tcpTimedOut(connection) }
		#expect(failed != nil)
	}

	@Test("Acknowledged zero-window probes keep an owned connection, but not a released one", arguments: [false, true])
	func acknowledgedProbes(released: Bool) throws {
		var pair = try Self.zeroWindow()
		let condition4 = Self.probing(pair.client)
		#expect(condition4)
		if released { pair.client.releaseTCP(pair.connection) }
		var now = Duration.seconds(3)
		for _ in 0..<40 {
			guard let deadline = pair.client.nextTCPDeadline else { break }
			now = max(now, deadline)
			Self.exchange(&pair.client, &pair.server, now: now)
		}
		let state = TCPSocketLifetimeTests.socketState(pair.client, remote: Self.server)
		if released {
			// A peer that keeps acknowledging probes cannot hold an orphan.
			#expect(state == nil)
		} else {
			#expect(state == .established)
			let condition5 = !pair.client.tcpTimedOut(pair.connection)
			#expect(condition5)
		}
	}

	@Test("An accepted connection's keepalive closes it after Go's two hours and nine probes")
	func keepaliveTimesOut() throws {
		var pair = try Self.established()
		let accepted = pair.accepted
		var probes = 0
		var first: Duration?
		var now = Duration.zero
		while !pair.server.tcpTimedOut(accepted), probes < 20 {
			guard let deadline = pair.server.nextTCPDeadline else { break }
			now = max(now, deadline)
			let sent = pair.server.pollTCP(now: now).count
			if sent > 0, first == nil { first = now }
			probes += sent
		}
		#expect(first == .seconds(7200))
		#expect(probes == 9)
		let condition6 = pair.server.tcpTimedOut(accepted)
		#expect(condition6)
		#expect(now == .seconds(7200 + 9 * 75))
		// Outgoing connections have no keepalive, as in Go's netstack.
		#expect(pair.client.nextTCPDeadline == nil)
	}

	@Test("A peer that answers keepalives keeps the accepted connection")
	func keepaliveAnswered() throws {
		var pair = try Self.established()
		var now = Duration.zero
		for _ in 0..<5 {
			guard let deadline = pair.server.nextTCPDeadline else { break }
			now = max(now, deadline)
			Self.exchange(&pair.server, &pair.client, now: now)
		}
		#expect(now >= .seconds(5 * 7200))
		#expect(try pair.server.tcpState(pair.accepted) == .established)
		let condition7 = !pair.server.tcpTimedOut(pair.accepted)
		#expect(condition7)
	}
}
