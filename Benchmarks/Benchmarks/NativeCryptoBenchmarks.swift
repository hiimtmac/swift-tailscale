// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/native_crypto.rs; preparation is not timed.
import Benchmark
import CryptoPrimitives
import Keys
private let agreementPrivate = try! NodePrivateKey(bytes: InlineArray(repeating: 7))
private let agreementPublic = try! NodePrivateKey(bytes: InlineArray(repeating: 9)).publicKey
private let cipher = ChaCha20Poly1305(key: InlineArray(repeating: 7))
private let aad = InlineArray<32, UInt8>(repeating: 5)
private let plaintext = InlineArray<1280, UInt8> { UInt8(truncatingIfNeeded: $0 * 31 + 19) }

private struct EncryptedInput {
	let ciphertext: InlineArray<1280, UInt8>
	let tag: InlineArray<16, UInt8>
}

@inline(never)
private func agreementBatch() -> Int {
	var total = 0
	for _ in 0..<64 {
		blackHole(agreementPublic)
		let shared = try! agreementPrivate.sharedSecret(with: agreementPublic)
		total += shared.withBytes {
			blackHole($0[0])
			return Int($0[0]) + Int($0[31])
		}
	}
	return total
}

private func encryptedInputs(count: Int) -> [EncryptedInput] {
	(0..<64).map { i in
		let nonce = InlineArray<12, UInt8> { $0 == 4 ? UInt8(i) : 0 }
		var buffer = plaintext
		let tag = { () -> InlineArray<16, UInt8> in
			var storage = buffer.mutableSpan
			var payload = storage._mutatingExtracting(..<count)
			return try! cipher.seal(nonce: nonce, authenticating: aad.span, inPlace: &payload)
		}()
		return EncryptedInput(ciphertext: buffer, tag: tag)
	}
}

@inline(never)
private func sealBatch(count: Int) -> Int {
	var total = 0
	for i in 0..<64 {
		let nonce = InlineArray<12, UInt8> { $0 == 4 ? UInt8(i) : 0 }
		var buffer = plaintext
		let tag = { () -> InlineArray<16, UInt8> in
			var storage = buffer.mutableSpan
			var payload = storage._mutatingExtracting(..<count)
			return try! cipher.seal(nonce: nonce, authenticating: aad.span, inPlace: &payload)
		}()
		blackHole(buffer)
		blackHole(tag)
		total += Int(buffer[0]) + Int(tag[15])
	}
	return total
}

@inline(never)
private func openBatch(
	_ inputs: Span<EncryptedInput>,
	count: Int
) -> Int {
	var total = 0
	for i in 0..<64 {
		let nonce = InlineArray<12, UInt8> { $0 == 4 ? UInt8(i) : 0 }
		var buffer = inputs[i].ciphertext
		do {
			var storage = buffer.mutableSpan
			var payload = storage._mutatingExtracting(..<count)
			try! cipher.open(
				nonce: nonce,
				authenticating: aad.span,
				inPlace: &payload,
				tag: inputs[i].tag
			)
		}
		blackHole(buffer)
		total += Int(buffer[0]) + Int(buffer[count - 1])
	}
	return total
}

#if canImport(Darwin)
	// Diagnostic: the Apple 26 fallback, called directly so an Apple
	// 27+ host measures it. Allocations are expected; there is no zero guard.
	@inline(never)
	private func sealApple26Batch(count: Int) -> Int {
		var total = 0
		for i in 0..<64 {
			let nonce = InlineArray<12, UInt8> { $0 == 4 ? UInt8(i) : 0 }
			var buffer = plaintext
			let tag = { () -> InlineArray<16, UInt8> in
				var storage = buffer.mutableSpan
				var payload = storage._mutatingExtracting(..<count)
				return try! cipher.sealApple26(nonce: nonce, authenticating: aad.span, &payload)
			}()
			blackHole(buffer)
			blackHole(tag)
			total += Int(buffer[0]) + Int(tag[15])
		}
		return total
	}

	@inline(never)
	private func openApple26Batch(
		_ inputs: Span<EncryptedInput>,
		count: Int
	) -> Int {
		var total = 0
		for i in 0..<64 {
			let nonce = InlineArray<12, UInt8> { $0 == 4 ? UInt8(i) : 0 }
			var buffer = inputs[i].ciphertext
			do {
				var storage = buffer.mutableSpan
				var payload = storage._mutatingExtracting(..<count)
				try! cipher.openApple26(nonce: nonce, authenticating: aad.span, &payload, tag: inputs[i].tag)
			}
			blackHole(buffer)
			total += Int(buffer[0]) + Int(buffer[count - 1])
		}
		return total
	}
#endif

extension Runner {
	static func registerNativeCryptoBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		let agreementChecksum = agreementBatch()
		precondition(agreementChecksum == 8384)
		Benchmark("nativeCrypto.agreement", configuration: configuration) { _ in
			blackHole(agreementBatch())
		}
		for count in [32, 1280] {
			let inputs = encryptedInputs(count: count)
			precondition(openBatch(inputs.span, count: count) == 64 * (19 + Int(plaintext[count - 1])))
			precondition(sealBatch(count: count) == (count == 32 ? 16_530 : 15_504))
			precondition(
				sealBatch(count: count) == inputs.reduce(0) { $0 + Int($1.ciphertext[0]) + Int($1.tag[15]) }
			)
			Benchmark("nativeCrypto.seal.\(count)", configuration: configuration) { _ in
				blackHole(sealBatch(count: count))
			}
			Benchmark("nativeCrypto.open.\(count)", configuration: configuration) { _ in
				blackHole(openBatch(inputs.span, count: count))
			}
			#if canImport(Darwin)
				precondition(sealApple26Batch(count: count) == sealBatch(count: count))
				precondition(openApple26Batch(inputs.span, count: count) == openBatch(inputs.span, count: count))
				let fallback = Benchmark.Configuration(
					metrics: configuration.metrics,
					maxDuration: configuration.maxDuration,
					maxIterations: configuration.maxIterations,
					thresholds: [.wallClock: .init(relative: [.p50: 5])]
				)
				Benchmark("nativeCrypto.apple26.seal.\(count)", configuration: fallback) { _ in
					blackHole(sealApple26Batch(count: count))
				}
				Benchmark("nativeCrypto.apple26.open.\(count)", configuration: fallback) { _ in
					blackHole(openApple26Batch(inputs.span, count: count))
				}
			#endif
		}
	}
}
