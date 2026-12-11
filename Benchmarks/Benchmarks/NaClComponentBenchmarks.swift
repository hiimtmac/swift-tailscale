// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Diagnostic decomposition; existing end-to-end benchmark bodies stay unchanged.
import Benchmark
import CryptoPrimitives
import Keys
private let componentKey = try! NodePrivateKey(bytes: .init(repeating: 1))
private let componentPeer = try! NodePrivateKey(bytes: .init(repeating: 2)).publicKey
private let componentShared = try! componentKey.sharedSecretForNaCl(with: componentPeer)
private let componentNonce = InlineArray<24, UInt8>(repeating: 8)

@inline(never)
private func componentChecksum(_ bytes: Span<UInt8>) -> Int {
	var result = bytes.count
	#if APPLE_26_SUBSTITUTES
		for index in bytes.indices {
			let byte = bytes[index]
			result &+= Int(byte)
		}
	#else
		for byte in bytes { result &+= Int(byte) }
	#endif
	return result
}

@inline(never)
private func componentAgreement() -> Int {
	var result = 0
	for _ in 0..<32 {
		blackHole(componentPeer)
		let shared = try! componentKey.sharedSecretForNaCl(with: componentPeer)
		result &+= shared.withBytes { componentChecksum($0) }
	}
	return result
}

@inline(never)
private func componentNonces() -> Int {
	var result = 0
	for _ in 0..<32 {
		let nonce = SalsaBox.nonce()
		blackHole(nonce)
		result += nonce.count
	}
	return result
}

@inline(never)
private func componentBox(
	_ input: Span<UInt8>,
	opening: Bool
) -> Int {
	var result = 0
	for _ in 0..<32 {
		let output = componentShared.withBytes { shared in
			if opening {
				return try! SalsaBox.open(input, sharedSecret: shared, nonce: componentNonce)
			}
			return SalsaBox.seal(input, sharedSecret: shared, nonce: componentNonce)
		}
		result &+= componentChecksum(output.span)
		blackHole(output)
	}
	return result
}

extension Runner {
	static func registerNaClComponentBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		// Frozen checksums from the pinned Rust component reference; the checker
		// verifies the reference still produces them on every measurement run.
		precondition(componentAgreement() == 141_088)
		Benchmark("naclComponent.agreement32", configuration: configuration) { _ in
			blackHole(componentAgreement())
		}
		precondition(componentNonces() == 768)
		Benchmark("naclComponent.nonce32", configuration: configuration) { _ in
			blackHole(componentNonces())
		}
		for (count, expected) in [
			(32, 197_024), (78, 399_968), (1246, 5_307_520), (65_536, 268_919_488),
		] {
			let message = (0..<count).map { UInt8(truncatingIfNeeded: $0 &* 31 &+ 19) }
			let sealed = componentShared.withBytes {
				SalsaBox.seal(message.span, sharedSecret: $0, nonce: componentNonce)
			}
			precondition(32 * componentChecksum(sealed.span) == expected)
			precondition(
				componentBox(message.span, opening: false) == 32 * componentChecksum(sealed.span)
			)
			precondition(componentBox(sealed.span, opening: true) == 32 * componentChecksum(message.span))
			Benchmark("naclComponent.\(count).seal32", configuration: configuration) { _ in
				blackHole(componentBox(message.span, opening: false))
			}
			Benchmark("naclComponent.\(count).open32", configuration: configuration) { _ in
				blackHole(componentBox(sealed.span, opening: true))
			}
		}
	}
}
