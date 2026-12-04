// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Reference: tailscale-rs v0.6.1 ts_tunnel/src/endpoint.rs.
import CryptoPrimitives
import RuntimeSupport
import Testing

@testable import Tunnel

@Suite("Tunnel keepalive timers")
struct KeepaliveTests {
	@Test("Receive traffic schedules one keepalive and one follow-up")
	func coalescing() {
		let clock = CookieClock()
		var timer = Keepalive(clock: clock)
		timer.receivedTransport()
		expectTunnel(timer.nextDispatchRange?.start.offset == .seconds(9))
		expectTunnel(timer.nextDispatchRange?.end.offset == .seconds(11))
		clock.advance(to: .seconds(8))
		timer.receivedTransport()
		timer.receivedTransport()
		expectTunnel(!timer.isDue)
		clock.advance(to: .seconds(9))
		expectTunnel(timer.isDue)
		timer.didSendKeepalive()
		expectTunnel(timer.nextDispatchRange?.end.offset == .seconds(20))
		clock.advance(to: .seconds(20))
		timer.didSendKeepalive()
		expectTunnel(timer.nextDispatchRange == nil)
	}

	@Test("Explicit shutdown clears the pending keepalive")
	func cancellation() {
		let clock = CookieClock()
		var timer = Keepalive(clock: clock)
		timer.receivedTransport()
		timer.cancel()
		clock.advance(to: .seconds(20))
		expectTunnel(!timer.isDue && timer.nextDispatchRange == nil)
		timer.receivedTransport()
		expectTunnel(timer.nextDispatchRange?.end.offset == .seconds(31))
		timer.cancel()
		expectTunnel(timer.nextDispatchRange == nil)
	}

	@Test("Empty keepalives do not schedule a reply, as in wireguard-go (W4 amended)")
	func emptySchedules() throws {
		let clock = CookieClock()
		var receiver = Session(clock: clock)
		receiver.activate(BidiSession.timedSession(clock: clock, localID: 1, peerID: 2, initiator: false))
		var sender = BidiSession.timedSession(clock: clock, localID: 2, peerID: 1)
		// The fixture sessions have different direction keys; use the receiver's key.
		let cipher = ChaCha20Poly1305(key: InlineArray(repeating: 9))
		var empty = try transportPacket(counter: 0, cipher: cipher, receiverID: SessionID(1))
		do {
			var bytes = empty.mutableSpan
			_ = try receiver.decrypt(inPlace: &bytes)
		}
		clock.advance(to: .seconds(11))
		let reply = try receiver.sendKeepaliveIfDue()
		// Pinned Rust replied here, which bounced keepalives between idle peers.
		#expect(reply == nil)
		// Sending remains possible; an empty plaintext is a normal framed transport packet.
		var outgoing = InlineArray<32, UInt8>(repeating: 0)
		var bytes = outgoing.mutableSpan
		try sender.encrypt(inPlace: &bytes)
	}
}

extension KeepaliveTests {
	@Test("Structured driver sleeps on a manual clock and cancellation removes the waiter")
	func sleepingDriver() async {
		let clock = TunnelManualClock()
		var timer = Keepalive(clock: clock)
		timer.receivedTransport()
		let deadline = timer.nextDispatchRange!.end
		await withTaskGroup(of: Bool.self) { group in
			group.addTask {
				do {
					try await clock.sleep(until: deadline)
					return true
				} catch {
					return false
				}
			}
			let ready = await clock.waitForSleepers(1)
			#expect(ready)
			await clock.advance(by: .seconds(11))
			let woke = await group.next()
			#expect(woke == true)
		}
		expectTunnel(timer.isDue)
		timer.didSendKeepalive()
		expectTunnel(timer.nextDispatchRange == nil)
		await withTaskGroup(of: Bool.self) { group in
			group.addTask {
				do {
					try await clock.sleep(until: clock.now.advanced(by: .seconds(10)))
					return false
				} catch {
					return true
				}
			}
			_ = await clock.waitForSleepers(1)
			group.cancelAll()
			let cancelled = await group.next()
			#expect(cancelled == true)
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Authenticated transport drives keepalives; outgoing traffic does not cancel")
	func sessionIntegration() throws {
		let clock = CookieClock()
		var receiver = Session(clock: clock)
		receiver.activate(BidiSession.timedSession(clock: clock))
		var peer = BidiSession(
			sendCipher: ChaCha20Poly1305(key: InlineArray(repeating: 9)),
			receive: ReceiveSession(
				cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
				id: SessionID(2),
				clock: clock
			),
			peerID: SessionID(1),
			isInitiator: false
		)
		for seconds in [0, 12, 179] {
			clock.advance(to: .seconds(seconds))
			var data = transportPacket([42])
			var bytes = data.mutableSpan
			try peer.encrypt(inPlace: &bytes)
			_ = try receiver.decrypt(inPlace: &bytes)
			if seconds == 0 {
				clock.advance(to: .seconds(11))
				let pendingReply = try receiver.sendKeepaliveIfDue()
				var reply = try #require(pendingReply)
				var replyBytes = reply.mutableSpan
				let plaintext = try peer.decrypt(inPlace: &replyBytes)
				#expect(plaintext.isEmpty)
				expectTunnel(receiver.nextDispatchRange?.end.offset == .seconds(185))
			} else if seconds == 12 {
				var output = InlineArray<32, UInt8>(repeating: 0)
				var outputBytes = output.mutableSpan
				try receiver.encrypt(inPlace: &outputBytes)
				expectTunnel(receiver.nextDispatchRange?.end.offset == .seconds(23))
			} else {
				clock.advance(to: .seconds(190))
				let reply = try receiver.sendKeepaliveIfDue()
				#expect(reply == nil)
				expectTunnel(!receiver.isActive && receiver.nextDispatchRange == nil)
			}
		}
	}

	@Test("Rejected authentication cannot schedule a keepalive")
	func invalidData() throws {
		let clock = CookieClock()
		var session = Session(clock: clock)
		session.activate(BidiSession.timedSession(clock: clock))
		var packet = transportPacket([42])
		packet[0] = 4
		packet[4] = 1
		var bytes = packet.mutableSpan
		#expect(throws: TransportError.cipher(.authenticationFailed)) {
			_ = try session.decrypt(inPlace: &bytes)
		}
		expectTunnel(session.nextDispatchRange?.end.offset == .seconds(185))
	}

	@Test("A keepalive wakeup after session expiry lets a later session rearm")
	func expiredSessionRearms() throws {
		let clock = CookieClock()
		var receiver = Session(clock: clock)
		let cipher = ChaCha20Poly1305(key: InlineArray(repeating: 9))
		receiver.activate(BidiSession.timedSession(clock: clock, localID: 1, peerID: 2, initiator: false))
		var first = try transportPacket(counter: 0, cipher: cipher, receiverID: SessionID(1))
		do {
			var bytes = first.mutableSpan
			_ = try receiver.decrypt(inPlace: &bytes)
		}
		clock.advance(to: .seconds(181))
		#expect(try receiver.sendKeepaliveIfDue() == nil)
		receiver.activate(BidiSession.timedSession(clock: clock, localID: 3, peerID: 2, initiator: false))
		// Only data arms the keepalive (W4 amended), so the later session gets data.
		var second = try transportDataPacket(counter: 0, cipher: cipher, receiverID: SessionID(3), payload: [0x45])
		do {
			var bytes = second.mutableSpan
			_ = try receiver.decrypt(inPlace: &bytes)
		}
		clock.advance(to: .seconds(192))
		#expect(try receiver.sendKeepaliveIfDue() != nil)
	}

	@Test("Pinned Rust retains the pending handle after an expired-session wakeup")
	func expiredPendingHandle() {
		let clock = CookieClock()
		var timer = Keepalive(clock: clock)
		timer.receivedTransport()
		clock.advance(to: .seconds(181))
		expectTunnel(timer.takeDue())
		// No didSendKeepalive call: the peer no longer has usable session keys.
		expectTunnel(timer.nextDispatchRange == nil)
		timer.receivedTransport()
		expectTunnel(timer.nextDispatchRange == nil)
		timer.cancel()
		timer.receivedTransport()
		expectTunnel(timer.nextDispatchRange?.end.offset == .seconds(192))
	}
}

/// A transport packet carrying `payload`, sealed as `transportPacket` seals an empty one.
func transportDataPacket(
	counter: UInt64,
	cipher: borrowing ChaCha20Poly1305,
	receiverID: SessionID,
	payload: [UInt8]
) throws(AEADError) -> [UInt8] {
	var packet = [UInt8](repeating: 0, count: 32 + payload.count)
	let header = TransportDataHeader(receiverID: receiverID, nonce: counter)
	let encoded = InlineArray<16, UInt8>(initializingWith: { header.append(to: &$0) })
	for i in 0..<16 { packet[i] = encoded[i] }
	var body = payload
	let tag: InlineArray<16, UInt8>
	do {
		var bytes = body.mutableSpan
		tag = try cipher.seal(nonce: NonceGenerator.transportNonce(counter), authenticating: Span(), inPlace: &bytes)
	}
	for i in 0..<payload.count { packet[16 + i] = body[i] }
	for i in 0..<16 { packet[16 + payload.count + i] = tag[i] }
	return packet
}
