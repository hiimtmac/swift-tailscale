// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import CryptoPrimitives
import Keys
import Noise
import Tunnel
private let tunnelA = try! NodePrivateKey(bytes: InlineArray(repeating: 7))
private let tunnelB = try! NodePrivateKey(bytes: InlineArray(repeating: 9))

@inline(never)
private func tunnelHandshakeBatch() -> Int {
	var count = 0
	for _ in 0..<16 {
		var first = Handshake(peerKey: tunnelB.publicKey, clock: SuspendingClock())
		var second = Handshake(peerKey: tunnelA.publicKey, clock: SuspendingClock())
		let initPacket = try! first.initiate(
			staticKey: tunnelA,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .zero)
		)
		blackHole(initPacket)
		let received = try! Tunnel::ReceivedHandshake(packet: initPacket.span, staticKey: tunnelB)
		let response = try! second.respond(
			to: received,
			senderID: SessionID(2),
			psk: InlineArray(repeating: 11)
		)
		blackHole(response)
		var initiator = BidiSession(
			try! first.finish(
				packet: response.span,
				staticKey: tunnelA,
				psk: InlineArray(repeating: 11)
			),
			clock: SuspendingClock()
		)
		var packet = InlineArray<32, UInt8>(repeating: 0)
		var bytes = packet.mutableSpan
		try! initiator.encrypt(inPlace: &bytes)
		let confirmed = try! second.confirm(inPlace: &bytes)
		if confirmed.localID == SessionID(2) { count += 1 }
	}
	return count
}

/// Sixteen exchanges between the same two peers, as rekeying repeats them.
/// The responder identifies the sender before authenticating its payload, as
/// an endpoint does, so both sides reuse their static-static agreement after
/// the first exchange.
@inline(never)
private func repeatedHandshakeBatch() -> Int {
	var count = 0
	var first = Handshake(peerKey: tunnelB.publicKey, clock: SuspendingClock())
	var second = Handshake(peerKey: tunnelA.publicKey, clock: SuspendingClock())
	for exchange in 0..<16 {
		let initPacket = try! first.initiate(
			staticKey: tunnelA,
			senderID: SessionID(UInt32(2 * exchange + 1)),
			timestamp: TAI64N(unixTime: .seconds(exchange))
		)
		blackHole(initPacket)
		let initiation = try! ReceivedInitiation(packet: initPacket.span, staticKey: tunnelB)
		let received = try! second.authenticate(initiation, staticKey: tunnelB)
		let response = try! second.respond(
			to: received,
			senderID: SessionID(UInt32(2 * exchange + 2)),
			psk: InlineArray(repeating: 11)
		)
		blackHole(response)
		var initiator = BidiSession(
			try! first.finish(
				packet: response.span,
				staticKey: tunnelA,
				psk: InlineArray(repeating: 11)
			),
			clock: SuspendingClock()
		)
		var packet = InlineArray<32, UInt8>(repeating: 0)
		var bytes = packet.mutableSpan
		try! initiator.encrypt(inPlace: &bytes)
		let confirmed = try! second.confirm(inPlace: &bytes)
		if confirmed.localID == SessionID(UInt32(2 * exchange + 2)) { count += 1 }
	}
	return count
}

/// The same exchange with tailscale/wireguard-go's hybrid IKhfs+psk2 (ML-KEM-768)
/// handshake: Tailcat `--hybrid` cost, with no classic baseline to guard.
@inline(never)
private func hybridHandshakeBatch() -> Int {
	var count = 0
	for _ in 0..<16 {
		var first = Handshake(peerKey: tunnelB.publicKey, clock: SuspendingClock())
		var second = Handshake(peerKey: tunnelA.publicKey, clock: SuspendingClock())
		let initPacket = try! first.initiateHybrid(
			staticKey: tunnelA,
			senderID: SessionID(1),
			timestamp: TAI64N(unixTime: .zero)
		)
		let received = try! Tunnel::ReceivedHandshake(packet: initPacket.bytes, staticKey: tunnelB)
		let response = try! second.respondHybrid(
			to: received,
			senderID: SessionID(2),
			psk: InlineArray(repeating: 11)
		)
		var initiator = BidiSession(
			try! first.finish(
				packet: response.bytes,
				staticKey: tunnelA,
				psk: InlineArray(repeating: 11)
			),
			clock: SuspendingClock()
		)
		var packet = InlineArray<32, UInt8>(repeating: 0)
		var bytes = packet.mutableSpan
		try! initiator.encrypt(inPlace: &bytes)
		let confirmed = try! second.confirm(inPlace: &bytes)
		if confirmed.localID == SessionID(2) { count += 1 }
	}
	return count
}

extension Runner {
	static func registerTunnelHandshakeBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		let input = InlineArray<116, UInt8> { UInt8($0) }
		let key = InlineArray<32, UInt8>(repeating: 7)
		Benchmark("tunnelHandshake.mac128", configuration: configuration) { _ in
			var count = 0
			for _ in 0..<1024 {
				blackHole(input)
				let mac = Blake2s128MAC.authenticate(input.span, key: key.span)
				blackHole(mac)
				if mac[0] != 0 { count += 1 }
			}
			precondition(count == 1024)
			blackHole(count)
		}
		let peer = tunnelB.publicKey
		let receiver = MACReceiver(localKey: peer)
		// Benchmark closures escape and require copyable captures. Construct the
		// noncopyable sender outside the timed iteration loop, once per batch.
		Benchmark("tunnelHandshake.macs", configuration: configuration) { _ in
			let sender = MACSender(peerKey: peer, clock: SuspendingClock())
			var count = 0
			for _ in 0..<1024 {
				var packet = InlineArray<148, UInt8> { UInt8($0) }
				do {
					var bytes = packet.mutableSpan
					blackHole(sender.writeMACs(to: &bytes))
				}
				blackHole(packet)
				if receiver.verifyMACs(packet.span) { count += 1 }
			}
			precondition(count == 1024)
			blackHole(count)
		}
		let cookiePeer = NodePublicKey(bytes: InlineArray { UInt8($0 * 3) })
		var reply = CookieReply()
		reply.nonce = InlineArray { UInt8($0 * 5) }
		reply.cookieSealed = [
			98, 252, 167, 191, 87, 218, 116, 243, 48, 47, 163, 167, 129, 59, 155, 116, 83, 137, 160, 86,
			124, 33, 25, 7, 226, 204, 122, 147, 175, 0, 12, 177,
		]
		let cookieReply = reply
		let aad = InlineArray<16, UInt8> { UInt8($0 * 7) }
		Benchmark("tunnelHandshake.cookie", configuration: configuration) { _ in
			var sender = MACSender(peerKey: cookiePeer, clock: SuspendingClock())
			var count = 0
			for _ in 0..<128 {
				blackHole(cookieReply)
				precondition(sender.receiveCookie(cookieReply, handshakeMAC: aad))
				var packet = InlineArray<148, UInt8>(repeating: 0)
				do {
					var bytes = packet.mutableSpan
					sender.writeMACs(to: &bytes)
				}
				blackHole(packet)
				var nonzero: UInt8 = 0
				for i in 132..<148 { nonzero |= packet[i] }
				if nonzero != 0 { count += 1 }
			}
			precondition(count == 128)
			blackHole(count)
		}
		precondition(tunnelHandshakeBatch() == 16)
		Benchmark("tunnelHandshake.exchangeTransport", configuration: configuration) { _ in
			blackHole(tunnelHandshakeBatch())
		}
		precondition(repeatedHandshakeBatch() == 16)
		// Measured, not guarded: no Rust counterpart; tailscale-rs repeats the
		// static-static agreement on every handshake.
		var repeated = configuration
		repeated.thresholds = [:]
		Benchmark("tunnelHandshake.repeatedExchange", configuration: repeated) { _ in
			blackHole(repeatedHandshakeBatch())
		}
		precondition(hybridHandshakeBatch() == 16)
		// Measured, not guarded: a new workload with nothing to compare against.
		var hybrid = configuration
		hybrid.thresholds = [:]
		Benchmark("tunnelHandshake.hybridExchangeTransport", configuration: hybrid) { _ in
			blackHole(hybridHandshakeBatch())
		}
	}
}
