// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Matched by derp_handshake_reference.rs. Each batch includes fixed key import/public derivation.
import Benchmark
import DERP
import Keys
private let handshakeInfo = Array(
	#"{"version":2,"tokenBucketBytesPerSecond":65536,"tokenBucketBytesBurst":131072}"#.utf8
)

@inline(never)
private func handshakeSeal(_ input: Span<UInt8>) -> Int {
	let key = try! NodePrivateKey(bytes: InlineArray(repeating: 1))
	let peerKey = try! NodePrivateKey(bytes: InlineArray(repeating: 2))
	let peer = DerpServerPublicKey(bytes: peerKey.publicKey.copyBytes())
	var total = 0
	for _ in 0..<128 {
		let output = try! NaClBox.seal(input, nonce: InlineArray(repeating: 3), peer: peer, key: key)
		total += output.count + Int(output[0])
		blackHole(output)
	}
	return total
}

@inline(never)
private func handshakeOpen(
	_ input: Span<UInt8>,
	decode: Bool,
	reject: Bool
) -> Int {
	let key = try! NodePrivateKey(bytes: InlineArray(repeating: 2))
	let peerKey = try! NodePrivateKey(bytes: InlineArray(repeating: 1))
	let peer = DerpServerPublicKey(bytes: peerKey.publicKey.copyBytes())
	var total = 0
	for _ in 0..<128 {
		do {
			let output = try NaClBox.open(input, nonce: InlineArray(repeating: 3), peer: peer, key: key)
			precondition(!reject)
			if decode {
				let info = try ServerInfoPayload.decode(output.span)
				total += info.version + info.tokenBucketBytesPerSecond + info.tokenBucketBytesBurst
				blackHole(info)
			} else {
				total += output.count + Int(output[0])
				blackHole(output)
			}
		} catch {
			precondition(reject)
			total += 1
		}
	}
	return total
}

extension Runner {
	static func registerDERPHandshakeBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		let sender = try! NodePrivateKey(bytes: InlineArray(repeating: 1))
		let receiver = try! NodePrivateKey(bytes: InlineArray(repeating: 2))
		let ciphertext = try! NaClBox.seal(
			handshakeInfo.span,
			nonce: InlineArray(repeating: 3),
			peer: DerpServerPublicKey(bytes: receiver.publicKey.copyBytes()),
			key: sender
		)
		precondition(handshakeSeal(handshakeInfo.span) == 128 * (ciphertext.count + Int(ciphertext[0])))
		precondition(
			handshakeOpen(ciphertext.span, decode: false, reject: false) == 128
				* (handshakeInfo.count + 123)
		)
		precondition(
			handshakeOpen(ciphertext.span, decode: true, reject: false) == 128 * (2 + 65_536 + 131_072)
		)
		Benchmark("derpHandshake.seal", configuration: configuration) { _ in
			blackHole(handshakeSeal(handshakeInfo.span))
		}
		Benchmark("derpHandshake.open", configuration: configuration) { _ in
			blackHole(handshakeOpen(ciphertext.span, decode: false, reject: false))
		}
		Benchmark("derpHandshake.authenticatedInfo", configuration: configuration) { _ in
			blackHole(handshakeOpen(ciphertext.span, decode: true, reject: false))
		}
		var altered = ciphertext
		altered[0] ^= 1
		let invalid = altered
		precondition(handshakeOpen(invalid.span, decode: false, reject: true) == 128)
		Benchmark("derpHandshake.reject", configuration: configuration) { _ in
			blackHole(handshakeOpen(invalid.span, decode: false, reject: true))
		}
	}
}
