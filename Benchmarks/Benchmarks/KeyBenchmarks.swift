// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_keys v0.6.1 workloads.
// Keep aligned with RustReference/benches/keys.rs.

import Benchmark
import Compatibility
import Keys
private let inputs: UniqueArray<InlineArray<32, UInt8>> = {
	var values = UniqueArray<InlineArray<32, UInt8>>()
	values.reserveCapacity(1024)
	for i in 0..<1024 { values.append(InlineArray { UInt8((i + $0 * 31) % 256) }) }
	return values
}()

private let exports: UniqueArray<Export<NodePrivateKey>> = {
	var values = UniqueArray<Export<NodePrivateKey>>()
	values.reserveCapacity(1024)
	for i in 0..<inputs.count { values.append(try! Export(bytes: inputs[i])) }
	return values
}()

private let publicKeys: UniqueArray<NodePublicKey> = {
	var values = UniqueArray<NodePublicKey>()
	values.reserveCapacity(1024)
	for i in 0..<inputs.count { values.append(NodePublicKey(bytes: inputs[i])) }
	return values
}()

@inline(never)
private func exportCreateReadDrop(_ inputs: Span<InlineArray<32, UInt8>>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		let key = try! Export<NodePrivateKey>(bytes: inputs[i])
		total += key.withBytes { Int($0[0]) + Int($0[31]) }
	}
	return total
}

@inline(never)
private func exportCloneReadDrop(_ inputs: Span<Export<NodePrivateKey>>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		let key = inputs[i].clone()
		total += key.withBytes { Int($0[0]) + Int($0[31]) }
	}
	return total
}

@inline(never)
private func publicEquality(_ inputs: Span<NodePublicKey>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		total += inputs[i] == inputs[(i + 256) % inputs.count] ? 1 : 0
	}
	return total
}

@inline(never)
private func importAndDerivePublic(_ inputs: Span<InlineArray<32, UInt8>>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		let key = try! NodePrivateKey(bytes: inputs[i])
		let publicKey = key.publicKey
		let bytes = publicKey.bytes
		total += Int(bytes[0]) + Int(bytes[31])
	}
	return total
}

private var configuration: Benchmark.Configuration {
	.init(
		metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
		maxDuration: .seconds(3),
		maxIterations: 1_000_000,
		thresholds: [
			.wallClock: .init(relative: [.p50: 5]),
			.mallocCountTotal: .init(absolute: [.p50: 0]),
		]
	)
}

extension Runner {
	static func registerKeyBenchmarks() {
		precondition(exportCreateReadDrop(inputs.span) == 261_120)
		precondition(exportCloneReadDrop(exports.span) == 261_120)
		precondition(publicEquality(publicKeys.span) == 1024)
		precondition(importAndDerivePublic(inputs.span) == 195512)
		Benchmark("keys.exportCreateReadDrop", configuration: configuration) { _ in
			blackHole(exportCreateReadDrop(inputs.span))
		}
		Benchmark("keys.exportCloneReadDrop", configuration: configuration) { _ in
			blackHole(exportCloneReadDrop(exports.span))
		}
		Benchmark("keys.publicEquality", configuration: configuration) { _ in
			blackHole(publicEquality(publicKeys.span))
		}
		Benchmark("keys.importAndDerivePublic", configuration: configuration) { _ in
			blackHole(importAndDerivePublic(inputs.span))
		}
	}
}
