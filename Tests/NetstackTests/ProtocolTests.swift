// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Netstack
import Testing
import Transport
import Tunnel

/// Compile and execution probes for the package contracts, not a userspace stack.
/// The corresponding Rust traits have no tests; socket tests belong to 11.4–11.6.
@Suite("Netstack protocol contracts")
struct ProtocolTests {
	@Test("Generic transport moves noncopyable packet batches across actor isolation")
	func packetOwnership() async throws {
		let transport = OwnedTransport(stack: StackProbe())
		var packets = UniqueArray<Packet>()
		packets.append(Packet([0x45, 1, 2].span))
		packets.append(Packet([0x60, 3, 4].span))
		try await ProtocolTests.send(packets, to: transport)
		let received = try await ProtocolTests.receive(from: transport)
		guard let received = consume received else {
			Issue.record("Missing packet batch")
			return
		}
		#expect(received.count == 2)
		let first = ProtocolTests.packetBytes(received[0])
		let second = ProtocolTests.packetBytes(received[1])
		#expect(first == [0x45, 1, 2])
		#expect(second == [0x60, 3, 4])
	}

	@Test("Receive preserves packets around a typed failure, then reports EOF")
	func receiveFailure() async throws {
		let stack = StackProbe()
		var before = UniqueArray<Packet>()
		before.append(Packet([0x45].span))
		try await stack.send(before)
		let prefix = try await ProtocolTests.receive(from: stack)
		guard let prefix = consume prefix else {
			Issue.record("Missing prefix packet")
			return
		}
		let first = ProtocolTests.packetBytes(prefix[0])
		#expect(first == [0x45])
		await stack.failNextReceive()
		var after = UniqueArray<Packet>()
		after.append(Packet([0x60].span))
		try await stack.send(after)
		do {
			_ = try await ProtocolTests.receive(from: stack)
			Issue.record("Expected typed receive failure")
		} catch {
			// The generic boundary retains the concrete error type.
			let failure: ProbeError = error
			#expect(failure == .receive)
		}
		let received = try await ProtocolTests.receive(from: stack)
		guard let received = consume received else {
			Issue.record("Failure discarded a later packet")
			return
		}
		let later = ProtocolTests.packetBytes(received[0])
		#expect(later == [0x60])
		let end = try await ProtocolTests.receive(from: stack)
		if case .some = consume end { Issue.record("Expected permanent EOF") }
	}

	@Test("Generic stack accepts replacement addresses and uses its supplied clock")
	func stackControl() async throws {
		let stack = StackProbe()
		let clock = ClockProbe()
		let addresses: [IPAddress] = [
			.v4([100, 64, 0, 1]),
			.v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
		]
		try await ProtocolTests.configure(stack, addresses: addresses, clock: clock)
		#expect(await stack.addresses == addresses)
		#expect(await clock.requestedDeadline == .seconds(1))
		try await stack.setAddresses([])
		#expect(await stack.addresses.isEmpty)
	}

	@Test("Structured child cancellation crosses the generic typed-throws boundary")
	func cancellation() async {
		let stack = StackProbe()
		await withTaskGroup(of: ProbeError?.self) { group in
			group.cancelAll()
			group.addTask {
				do throws(ProbeError) {
					try await ProtocolTests.configure(stack, addresses: [], clock: ClockProbe())
					return nil
				} catch {
					return error
				}
			}
			#expect(await group.next() == .some(.cancelled))
		}
	}
}

private enum ProbeError: Error { case receive, cancelled }

private struct OwnedTransport: ~Copyable, PacketTransport {
	let stack: StackProbe

	func send(_ packets: consuming UniqueArray<Packet>) async throws(ProbeError) {
		try await stack.send(packets)
	}

	func receive() async throws(ProbeError) -> UniqueArray<Packet>? {
		try await stack.receive()
	}
}

/// A finite scripted exchange, deliberately without a device or socket engine.
private actor StackProbe: NetStack {
	typealias Failure = ProbeError
	private var packets = UniqueArray<Packet>()
	private var failReceive = false
	private(set) var addresses: [IPAddress] = []

	func send(_ input: consuming UniqueArray<Packet>) throws(ProbeError) {
		var input = consume input
		input.edit { packets.append(moving: &$0) }
	}

	func receive() throws(ProbeError) -> UniqueArray<Packet>? {
		if failReceive {
			failReceive = false
			throw .receive
		}
		guard !packets.isEmpty else { return nil }
		return exchange(&packets, with: UniqueArray())
	}

	func failNextReceive() {
		failReceive = true
	}

	func setAddresses(_ addresses: [IPAddress]) throws(ProbeError) {
		self.addresses = addresses
	}

	func run<C: Clock<Duration>>(clock: C) async throws(ProbeError) {
		do { try await clock.sleep(until: clock.now.advanced(by: .seconds(1)), tolerance: nil) } catch {
			throw .cancelled
		}
	}
}

/// Records clock injection without introducing a timer or wall-clock wait.
private actor ClockProbe: Clock {
	struct Instant: InstantProtocol {
		var offset: Duration = .zero

		func advanced(by duration: Duration) -> Self {
			Self(offset: offset + duration)
		}

		func duration(to other: Self) -> Duration {
			other.offset - offset
		}

		static func < (
			lhs: Self,
			rhs: Self
		) -> Bool {
			lhs.offset < rhs.offset
		}
	}
	nonisolated var now: Instant { Instant() }
	nonisolated var minimumResolution: Duration { .nanoseconds(1) }
	private(set) var requestedDeadline: Duration?

	func sleep(
		until deadline: Instant,
		tolerance: Duration?
	) throws(CancellationError) {
		guard !Task.isCancelled else { throw CancellationError() }
		requestedDeadline = deadline.offset
	}
}

extension ProtocolTests {
	fileprivate static func send<T: PacketTransport & ~Copyable>(
		_ packets: consuming UniqueArray<Packet>,
		to transport: borrowing T
	) async throws(T.Failure) {
		try await transport.send(packets)
	}

	fileprivate static func receive<T: PacketTransport & ~Copyable>(
		from transport: borrowing T
	) async throws(T.Failure) -> UniqueArray<Packet>? {
		try await transport.receive()
	}

	fileprivate static func configure<S: NetStack & ~Copyable, C: Clock<Duration>>(
		_ stack: borrowing S,
		addresses: [IPAddress],
		clock: C
	) async throws(S.Failure) {
		try await stack.setAddresses(addresses)
		try await stack.run(clock: clock)
	}
	// Keep span inspection in a synchronous borrow scope, as in the Tunnel tests.
	fileprivate static func packetBytes(_ packet: borrowing Packet) -> [UInt8] {
		let bytes = packet.bytes
		return bytes.indices.map { bytes[$0] }
	}
}
