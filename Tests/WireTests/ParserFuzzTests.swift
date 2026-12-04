// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Testing
import WireFuzzSupport

// Keep the body compiled and retain Linux coverage until the provider fix is
// validated on normal macOS worker stacks. Evidence and removal criteria:
// `Sources/JSONSupport/JSONSupport.docc/NewCodableDependency.md`,
// "macOS JSON boundary sweep stack overflow".
private var jsonBoundarySweepNeedsStackFix: Bool {
	#if os(macOS)
		true
	#else
		false
	#endif
}

@Suite("Wire parser fuzz invariants")
struct ParserFuzzTests {
	@Test("Existing Rust parser corpora satisfy the fuzz oracle")
	func referenceCorpora() {
		for corpus in [
			ipv4ReferenceCases, ipv6ReferenceCases, udpReferenceCases, tcpReferenceCases,
			icmpv4ReferenceCases, icmpv6ReferenceCases,
		] {
			for line in corpus.split(separator: "\n") {
				let input = line.split(separator: "|", omittingEmptySubsequences: false)[0]
				let bytes = input.split(separator: ",").map { UInt8($0)! }
				ParserFuzz.exercise(bytes.span)
			}
		}
	}

	@Test("Maximum fuzz input and bounded oversized replay")
	func maximumLength() {
		var bytes = UniqueArray<UInt8>()
		for i in 0..<65_536 { bytes.append(UInt8(truncatingIfNeeded: i)) }
		bytes[0] = 0x4f
		bytes[12] = 0xf0
		ParserFuzz.exercise(bytes.span.extracting(..<65_535))
		ParserFuzz.exercise(bytes.span)
	}

	@Test(
		"Every short length, alignment, version, and offset nibble",
		.disabled(
			if: jsonBoundarySweepNeedsStackFix,
			"Temporary: New Codable nested-JSON stack overflow on macOS; see Sources/JSONSupport/JSONSupport.docc/NewCodableDependency.md"
		)
	)
	func boundaries() {
		for count in 0...80 {
			for value in UInt8.min...UInt8.max {
				var bytes = UniqueArray<UInt8>()
				for _ in 0..<7 { bytes.append(0) }
				for _ in 0..<count { bytes.append(value) }
				ParserFuzz.exercise(bytes.span.extracting(7...))
			}
		}
	}
}
