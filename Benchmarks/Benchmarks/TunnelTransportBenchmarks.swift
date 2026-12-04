// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import CryptoPrimitives
import Tunnel

extension Runner {
	// Swift uses Go's receive policy (128 words and a counter cutoff).
	// The Rust reference retains its original four-word window; these inputs are
	// accepted by both. Report the policy/storage difference with every comparison.
	static func registerTunnelTransportBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		Benchmark("tunnelTransport.replay", configuration: configuration) { _ in
			var window = ReplayWindow()
			var count = 0
			for group: UInt64 in 0..<512 {
				for offset: UInt64 in [7, 0, 6, 1, 5, 2, 4, 3] {
					let counter = group * 8 + offset
					blackHole(counter)
					if window.check(counter) {
						window.set(counter)
						count += 1
					}
					precondition(!window.check(counter))
				}
			}
			precondition(count == 4096)
			blackHole(count)
		}
		for size in [0, 64, 1420] {
			Benchmark("tunnelTransport.roundTrip\(size)", configuration: configuration) { _ in
				var send = BidiSession(
					sendCipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
					receive: ReceiveSession(
						cipher: ChaCha20Poly1305(key: InlineArray(repeating: 9)),
						id: SessionID(1),
						clock: SuspendingClock()
					),
					peerID: SessionID(2),
					isInitiator: true
				)
				var recv = ReceiveSession(
					cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)),
					id: SessionID(2),
					clock: SuspendingClock()
				)
				var storage = InlineArray<1452, UInt8>(repeating: 0)
				var count = 0
				for _ in 0..<128 {
					var all = storage.mutableSpan
					var packet = all._mutatingExtracting(..<(size + 32))
					for i in 0..<size { packet[16 + i] = UInt8(truncatingIfNeeded: i * 17 + 3) }
					try! send.encrypt(inPlace: &packet)
					blackHole(packet[16])
					let plaintext = try! recv.decrypt(inPlace: &packet)
					if plaintext.count == size { count += 1 }
					blackHole(packet[16])
				}
				precondition(count == 128)
				blackHole(count)
			}
		}
	}
}
