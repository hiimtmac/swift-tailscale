// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Swift-only diagnostics; no matched Rust key-text harness is retained.

import Benchmark
import Compatibility
import Keys
private let publicKeys: UniqueArray<NodePublicKey> = {
	var values = UniqueArray<NodePublicKey>()
	values.reserveCapacity(1024)
	for i in 0..<1024 {
		values.append(NodePublicKey(bytes: InlineArray { UInt8((i + $0 * 31) % 256) }))
	}
	return values
}()

private let textKeys: UniqueArray<String> = {
	var values = UniqueArray<String>()
	values.reserveCapacity(1024)
	for i in 0..<publicKeys.count { values.append(publicKeys[i].description) }
	return values
}()

private let privateKeys: UniqueArray<Export<NodePrivateKey>> = {
	var values = UniqueArray<Export<NodePrivateKey>>()
	values.reserveCapacity(1024)
	for i in 0..<1024 {
		values.append(try! Export(bytes: InlineArray { UInt8((i + $0 * 31) % 256) }))
	}
	return values
}()

@inline(never)
private func parse(_ input: Span<String>) -> Int {
	var total = 0
	for i in 0..<input.count {
		let key = try! NodePublicKey(text: input[i])
		let bytes = key.bytes
		total += Int(bytes[0]) + Int(bytes[31])
	}
	return total
}

@inline(never)
private func formatPublic(_ input: Span<NodePublicKey>) -> Int {
	var total = 0
	for i in 0..<input.count {
		let text = input[i].description
		blackHole(text)
		total += text.utf8.count
	}
	return total
}

@inline(never)
private func formatPrivate(_ input: Span<Export<NodePrivateKey>>) -> Int {
	var total = 0
	for i in 0..<input.count {
		let text = input[i].text
		blackHole(text)
		total += text.utf8.count
	}
	return total
}

extension Runner {
	static func registerKeyTextBenchmarks() {
		precondition(parse(textKeys.span) == 261_120)
		precondition(formatPublic(publicKeys.span) == 73_728)
		precondition(formatPrivate(privateKeys.span) == 73_728)
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		Benchmark("keyText.publicParse", configuration: configuration) { _ in
			blackHole(parse(textKeys.span))
		}
		Benchmark("keyText.publicFormat", configuration: configuration) { _ in
			blackHole(formatPublic(publicKeys.span))
		}
		Benchmark("keyText.privateFormat", configuration: configuration) { _ in
			blackHole(formatPrivate(privateKeys.span))
		}
	}
}
