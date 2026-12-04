// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The unoptimized entry points preserve calls to optimized clearing loops.
/// Keeping generic iteration out of those entry points avoids the allocations
/// measured in nacl-12-1-swift-v1-disco/derp. The code-generation gate checks
/// both calls and stores at -O and under consumer optimization. This covers
/// addressable scratch storage, not compiler-created copies or registers.
enum NaClScratch {
	@inline(never)
	@_optimize(none)
	static func clear(_ words: consuming MutableSpan<UInt8>) {
		overwrite(words)
	}

	@inline(never)
	@_optimize(none)
	static func clear(_ words: consuming MutableSpan<UInt32>) {
		overwrite(words)
	}

	@inline(never)
	@_optimize(none)
	static func clear(_ words: consuming MutableSpan<UInt64>) {
		overwrite(words)
	}

	@inline(never)
	private static func overwrite(_ words: consuming MutableSpan<UInt8>) {
		var words = words
		for i in words.indices { words[i] = 0 }
	}

	@inline(never)
	private static func overwrite(_ words: consuming MutableSpan<UInt32>) {
		var words = words
		for i in words.indices { words[i] = 0 }
	}

	@inline(never)
	private static func overwrite(_ words: consuming MutableSpan<UInt64>) {
		var words = words
		for i in words.indices { words[i] = 0 }
	}
}
