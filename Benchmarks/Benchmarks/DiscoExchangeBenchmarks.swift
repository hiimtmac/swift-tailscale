// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Swift-only Disco admission workloads through PeerRuntime (DX3). There is no
// Rust counterpart: Rust's Disco actor is not separately benchmarked.
import BART
import Benchmark
import Compatibility
import Control
import Dataplane
import DataplaneNative
import Disco
import Keys
import Transport
import Tunnel

import struct Disco.Endpoint

private let exchangeUDP = UnderlayTransportID(1)
private let exchangeSource = UnderlayDestination(
	transport: exchangeUDP,
	endpoint: DiscoAddress.udp(Endpoint(address: .v4([192, 0, 2, 1]), port: 41641))
)

private func exchangePeer() -> Control::Node {
	var node = Control::Node()
	node.id = 2
	node.stableId = "stable-2"
	node.name = "peer.tail.ts.net."
	node.key = NodePublicKey(bytes: .init(repeating: 2))
	node.discoKey = try! DiscoPrivateKey(bytes: .init(repeating: 1)).publicKey
	node.addresses = [try! IPPrefixText("100.64.0.2/32")]
	return node
}

private func exchangeSnapshot() -> NetmapSnapshot {
	var local = Control::Node()
	local.id = 1
	local.stableId = "stable-1"
	local.key = NodePublicKey(bytes: .init(repeating: 9))
	local.addresses = [try! IPPrefixText("100.64.0.1/32")]
	let peer = exchangePeer()
	return NetmapSnapshot(node: local, peers: [peer.id: peer])
}

/// One runtime per workload, configured in setup with a single admitted peer.
private final class ExchangeFixture: Sendable {
	let runtime = PeerRuntime(
		key: try! NodePrivateKey(bytes: .init(repeating: 3)),
		clock: ContinuousClock(),
		overlay: OverlayTransportID(1),
		relayEndpoint: { DiscoAddress.relay($0) }
	)

	func configure() async throws {
		try await runtime.configureDisco(key: DiscoKeyPair(bytes: .init(repeating: 2)))
		await runtime.apply(exchangeSnapshot())
	}

	/// Each packet is a separate actor call, as the UDP receive path makes them.
	func receive(_ packets: [[UInt8]]) async -> (answered: Int, rejected: Int) {
		var answered = 0
		var rejected = 0
		for bytes in packets {
			do {
				let output = try await runtime.receiveDisco(
					Tunnel::Packet(bytes.span),
					from: exchangeSource,
					udpTransport: exchangeUDP
				)
				answered += output.toPeers.batches.count
			} catch {
				precondition(error == .crypto(.authenticationFailed))
				rejected += 1
			}
		}
		return (answered, rejected)
	}
}

/// Thirty-two Pings with distinct transactions from the configured peer, or the
/// same Pings resealed by an attacker while naming the peer's Disco key.
private func exchangePackets(forged: Bool) -> [[UInt8]] {
	let peer = try! DiscoKeyPair(bytes: .init(repeating: 1))
	let attacker = try! DiscoKeyPair(bytes: .init(repeating: 4))
	let local = try! DiscoPrivateKey(bytes: .init(repeating: 2)).publicKey
	let claimed = peer.publicKey.bytes
	var packets: [[UInt8]] = []
	for index in 0..<32 {
		let body: [UInt8] =
			[1, 0] + [UInt8](repeating: UInt8(index), count: 12) + [UInt8](repeating: 2, count: 32)
		let sealed =
			forged
			? try! CryptoBox.seal(body.span, to: local, using: attacker)
			: try! CryptoBox.seal(body.span, to: local, using: peer)
		var bytes = sealed.span.indices.map { sealed[$0] }
		if forged {
			// The clear header follows the six-byte magic; claim the peer's key.
			for offset in 0..<32 { bytes[6 + offset] = claimed[offset] }
		}
		packets.append(bytes)
	}
	return packets
}

extension Runner {
	static func registerDiscoExchangeBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 100_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for forged in [false, true] {
			let packets = exchangePackets(forged: forged)
			let fixture = ExchangeFixture()
			let name = forged ? "discoExchange.forged32" : "discoExchange.ping32"
			Benchmark(
				name,
				configuration: configuration,
				closure: { _ in
					let result = await fixture.receive(packets)
					precondition(forged ? result == (0, 32) : result == (32, 0))
					blackHole(result.answered + result.rejected)
				},
				setup: { try await fixture.configure() }
			)
		}
	}
}
