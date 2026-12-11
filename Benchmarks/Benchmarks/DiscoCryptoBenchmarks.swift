// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Compatibility
import Disco
import Keys

@inline(never)
private func cryptoChecksum(_ bytes: Span<UInt8>) -> Int {
	var total = bytes.count
	#if APPLE_26_SUBSTITUTES
		for index in bytes.indices {
			let byte = bytes[index]
			total &+= Int(byte)
		}
	#else
		for byte in bytes { total &+= Int(byte) }
	#endif
	return total
}

// Both languages import fixed keys once per 32-message batch. Actual protocol
// seal/open calls, buffer ownership and complete output observation are measured.
@inline(never)
private func cryptoSeal(_ message: Span<UInt8>) -> Int {
	let sender = try! DiscoKeyPair(bytes: .init(repeating: 1))
	let peer = try! DiscoPrivateKey(bytes: .init(repeating: 2)).publicKey
	var total = 0
	for _ in 0..<32 {
		let packet = try! CryptoBox.seal(message, to: peer, using: sender, nonce: .init(repeating: 8))
		total &+= cryptoChecksum(packet.span)
	}
	return total
}

@inline(never)
private func cryptoOpen(
	_ packet: Span<UInt8>,
	reject: Bool
) -> Int {
	let receiver = try! DiscoPrivateKey(bytes: .init(repeating: 2))
	var total = 0
	for _ in 0..<32 {
		do {
			let plaintext = try CryptoBox.open(packet, using: receiver)
			precondition(!reject)
			total &+= cryptoChecksum(plaintext.span)
		} catch {
			precondition(reject && error == .authenticationFailed)
			total += 1
		}
	}
	return total
}

extension Runner {
	static func registerDiscoCryptoBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		let endpoint = [UInt8](repeating: 7, count: 16) + [4, 210]
		let ping =
			[UInt8(1), 0] + [UInt8](repeating: 7, count: 12)
			+ [UInt8](repeating: 9, count: 32)
		let inputs: [[UInt8]] = [
			ping + [UInt8](repeating: 0, count: 32),
			[UInt8(2), 0] + [UInt8](repeating: 7, count: 12) + endpoint,
			[UInt8(3), 0] + Array(repeating: endpoint, count: 8).flatMap(\.self),
			ping + [UInt8](repeating: 0, count: 1200),
		]
		let sender = try! DiscoKeyPair(bytes: .init(repeating: 1))
		let peer = try! DiscoPrivateKey(bytes: .init(repeating: 2)).publicKey
		for (name, input) in zip(["ping32", "pong", "callMeMaybe8", "ping1200"], inputs) {
			let sealed = try! CryptoBox.seal(
				input.span,
				to: peer,
				using: sender,
				nonce: .init(repeating: 8)
			)
			let packet = sealed.span.indices.map { sealed[$0] }
			precondition(cryptoSeal(input.span) == 32 * cryptoChecksum(packet.span))
			precondition(cryptoOpen(packet.span, reject: false) == 32 * cryptoChecksum(input.span))
			Benchmark("discoCrypto.\(name).seal32", configuration: configuration) { _ in
				blackHole(cryptoSeal(input.span))
			}
			Benchmark("discoCrypto.\(name).open32", configuration: configuration) { _ in
				blackHole(cryptoOpen(packet.span, reject: false))
			}
			if name == "ping32" {
				var invalid = packet
				invalid[62] ^= 1
				let altered = invalid
				precondition(cryptoOpen(altered.span, reject: true) == 32)
				Benchmark("discoCrypto.reject32", configuration: configuration) { _ in
					blackHole(cryptoOpen(altered.span, reject: true))
				}
			}
		}
	}
}
