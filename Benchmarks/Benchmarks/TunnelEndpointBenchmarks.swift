// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Compatibility
import Keys
import Tunnel
private let endpointA = try! NodePrivateKey(bytes: .init(repeating: 1))
private let endpointB = try! NodePrivateKey(bytes: .init(repeating: 2))

private struct EndpointBenchmarkPair: ~Copyable {
	var a = Endpoint(key: endpointA.clone(), clock: SuspendingClock())
	var b = Endpoint(key: endpointB.clone(), clock: SuspendingClock())

	init() {
		a.upsertPeer(PeerConfig(id: PeerID(1), key: endpointB.publicKey, psk: .init(repeating: 3)))
		b.upsertPeer(PeerConfig(id: PeerID(1), key: endpointA.publicKey, psk: .init(repeating: 3)))
	}

	static func wire(_ result: consuming EndpointOutput) -> UniqueArray<Packet> {
		var result = consume result
		var packets = UniqueArray<Packet>()
		packets.reserveCapacity(result.toPeers.count)
		while !result.toPeers.isEmpty { packets.append(result.toPeers.remove(at: 0).packet) }
		return packets
	}

	mutating func establish(backlog: Int = 1) -> Int {
		let payload = InlineArray<4, UInt8>(repeating: 7)
		var packets = UniqueArray<Packet>()
		for _ in 0..<backlog { packets.append(Packet(payload.span)) }
		let initiation = a.send(to: PeerID(1), packets: packets, unixTime: .zero)
		let response = b.receive(Self.wire(initiation), unixTime: .zero)
		let confirmation = a.receive(Self.wire(response), unixTime: .zero)
		let delivered = b.receive(Self.wire(confirmation), unixTime: .zero)
		return delivered.toLocal.count
	}

	mutating func roundTrip(_ payload: Span<UInt8>) -> Int {
		var packets = UniqueArray<Packet>()
		packets.append(Packet(payload))
		let encrypted = a.send(to: PeerID(1), packets: packets, unixTime: .zero)
		var clear = b.receive(Self.wire(encrypted), unixTime: .zero)
		precondition(clear.toLocal.count == 1)
		var reply = UniqueArray<Packet>()
		reply.append(clear.toLocal.remove(at: 0).packet)
		let back = b.send(to: PeerID(1), packets: reply, unixTime: .zero)
		let result = a.receive(Self.wire(back), unixTime: .zero)
		precondition(result.toLocal.count == 1)
		return result.toLocal[0].packet.count
	}
}

/// Initiations whose MACs are valid for `endpointB` but whose Noise body is
/// garbage: MAC1 needs only the public key, so anyone can produce these.
private let forgedInitiations: [[UInt8]] = (0..<256).map { id in
	var bytes = [UInt8](repeating: 0x5a, count: 148)
	bytes[0] = 1
	bytes[1] = 0
	bytes[2] = 0
	bytes[3] = 0
	for index in 0..<4 { bytes[4 + index] = UInt8(truncatingIfNeeded: (id + 1) >> (8 * index)) }
	var span = bytes.mutableSpan
	MACSender(peerKey: endpointB.publicKey, clock: SuspendingClock()).writeMACs(to: &span)
	return bytes
}

extension Runner {
	static func registerTunnelEndpointBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for backlog in [1, 64] {
			Benchmark("tunnelEndpoint.establish\(backlog)", configuration: configuration) { _ in
				var count = 0
				for _ in 0..<16 {
					var pair = EndpointBenchmarkPair()
					count += pair.establish(backlog: backlog)
				}
				// The handshake backlog keeps up to 1,024 packets (W7), not Rust's 32.
				precondition(count == 16 * backlog)
				blackHole(count)
			}
		}
		// A burst of 1,024 forged initiations at an idle endpoint. Without W8's
		// under-load gate each one costs Noise's DH before failing; with it, the
		// endpoint answers with cookies once the burst exceeds its load threshold.
		Benchmark("tunnelEndpoint.initiationFlood1024", configuration: configuration) { _ in
			var endpoint = Endpoint(key: endpointB.clone(), clock: ContinuousClock())
			endpoint.upsertPeer(PeerConfig(id: PeerID(1), key: endpointA.publicKey, psk: .init(repeating: 3)))
			var responses = 0
			for _ in 0..<4 {
				var packets = UniqueArray<Packet>()
				packets.reserveCapacity(forgedInitiations.count)
				for bytes in forgedInitiations { packets.append(Packet(bytes.span)) }
				let output = endpoint.receive(packets, unixTime: .zero)
				responses += output.toPeers.count
			}
			precondition(responses == 0)
			blackHole(responses)
		}
		// Diagnostic: the per-traffic-batch deadline query scans every configured peer.
		// ContinuousClock is the production specialization.
		for count in [16, 1024] {
			Benchmark("tunnelDispatch.scan\(count)", configuration: configuration) { benchmark in
				var endpoint = Endpoint(key: endpointA.clone(), clock: ContinuousClock())
				for id in 1...count {
					var bytes = InlineArray<32, UInt8>(repeating: 9)
					bytes[0] = UInt8(truncatingIfNeeded: id)
					bytes[1] = UInt8(truncatingIfNeeded: id >> 8)
					endpoint.upsertPeer(
						PeerConfig(
							id: PeerID(UInt32(id)),
							key: NodePublicKey(bytes: bytes),
							psk: .init(repeating: 0)
						)
					)
				}
				// One pending handshake supplies a retry deadline.
				var packets = UniqueArray<Packet>()
				packets.append(Packet(InlineArray<4, UInt8>(repeating: 7).span))
				blackHole(endpoint.send(to: PeerID(1), packets: packets, unixTime: .zero).toPeers.count)
				var found = 0
				benchmark.startMeasurement()
				for _ in 0..<128 where endpoint.nextDispatchRange != nil { found += 1 }
				benchmark.stopMeasurement()
				precondition(found == 128)
				blackHole(found)
			}
			// What PeerRuntime now asks after each batch: only peers with traffic.
			Benchmark("tunnelDispatch.traffic\(count)", configuration: configuration) { benchmark in
				var endpoint = Endpoint(key: endpointA.clone(), clock: ContinuousClock())
				for id in 1...count {
					var bytes = InlineArray<32, UInt8>(repeating: 9)
					bytes[0] = UInt8(truncatingIfNeeded: id)
					bytes[1] = UInt8(truncatingIfNeeded: id >> 8)
					endpoint.upsertPeer(
						PeerConfig(
							id: PeerID(UInt32(id)),
							key: NodePublicKey(bytes: bytes),
							psk: .init(repeating: 0)
						)
					)
				}
				// The first send starts the handshake; doing it here keeps its X25519
				// work, about 84% of the loop otherwise, out of the measured region.
				var first = UniqueArray<Packet>()
				first.append(Packet(InlineArray<4, UInt8>(repeating: 7).span))
				blackHole(endpoint.send(to: PeerID(1), packets: first, unixTime: .zero).toPeers.count)
				precondition(endpoint.takeTrafficDispatchRange() != nil)
				var found = 0
				benchmark.startMeasurement()
				for _ in 0..<128 {
					var packets = UniqueArray<Packet>()
					packets.append(Packet(InlineArray<4, UInt8>(repeating: 7).span))
					blackHole(endpoint.send(to: PeerID(1), packets: packets, unixTime: .zero).toPeers.count)
					if endpoint.takeTrafficDispatchRange() != nil { found += 1 }
				}
				benchmark.stopMeasurement()
				precondition(found == 128)
				blackHole(found)
			}
		}
		for length in [64, 1420] {
			Benchmark("tunnelEndpoint.roundTrip\(length)", configuration: configuration) { _ in
				var pair = EndpointBenchmarkPair()
				precondition(pair.establish() == 1)
				var payload = UniqueArray<UInt8>()
				payload.reserveCapacity(length)
				for index in 0..<length { payload.append(UInt8(truncatingIfNeeded: index)) }
				var count = 0
				for _ in 0..<128 { count += pair.roundTrip(payload.span) }
				precondition(count == length * 128)
				blackHole(count)
			}
		}
	}
}
