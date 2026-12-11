// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import CryptoPrimitives
import Keys
import Noise
private let noiseProtocol = Array("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s".utf8)
private let noiseLocal = try! NodePrivateKey(bytes: InlineArray(repeating: 7))
private let noisePeer = try! NodePrivateKey(bytes: InlineArray(repeating: 9)).publicKey
private let noisePSK = InlineArray<32, UInt8>(repeating: 11)
private let noisePlaintext = InlineArray<1280, UInt8> { UInt8(truncatingIfNeeded: $0 * 31 + 19) }

@inline(never)
private func noiseSplitBatch(mixKey: Bool) -> Int {
	var total = 0
	for _ in 0..<64 {
		var state = State(protocolName: noiseProtocol.span)
		if mixKey { state.mixHashAndKey(noisePeer) }
		let session = state.finish(role: .initiator)
		var empty = MutableSpan<UInt8>()
		let tag = try! session.initiatorToResponder.seal(
			nonce: InlineArray(repeating: 0),
			authenticating: Span(),
			inPlace: &empty
		)
		blackHole(tag)
		total += Int(tag[0]) + Int(tag[15])
	}
	return total
}

@inline(never)
private func noiseSealBatch(count: Int) -> Int {
	var total = 0
	for _ in 0..<64 {
		let state = State(protocolName: noiseProtocol.span)
		var buffer = noisePlaintext
		var tag = InlineArray<16, UInt8>(repeating: 0)
		do {
			var storage = buffer.mutableSpan
			var message = storage._mutatingExtracting(..<count)
			_ = try! state.mixDH(privateKey: noiseLocal, publicKey: noisePeer)
				.mixPSK(noisePSK).seal(inPlace: &message, tag: &tag)
		}
		blackHole(buffer)
		blackHole(tag)
		total += Int(buffer[0]) + Int(tag[15])
	}
	return total
}

extension Runner {
	static func registerNoiseBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		precondition(noiseSplitBatch(mixKey: false) == 18_752)
		precondition(noiseSplitBatch(mixKey: true) == 14_464)
		precondition(noiseSealBatch(count: 32) == 19_968)
		precondition(noiseSealBatch(count: 1280) == 26_816)
		for mixKey in [false, true] {
			Benchmark(
				"noise.\(mixKey ? "mixKeySplitAndTag" : "splitAndTag")",
				configuration: configuration
			) { _ in
				blackHole(noiseSplitBatch(mixKey: mixKey))
			}
		}
		for count in [32, 1280] {
			Benchmark("noise.dhPSKSeal.\(count)", configuration: configuration) { _ in
				blackHole(noiseSealBatch(count: count))
			}
		}
	}
}
