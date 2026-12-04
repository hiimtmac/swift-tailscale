// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Entry point for the separately built fuzz runner in Validation/Fuzzing, which
/// compiles this module in its own package. Ordinary tests use the same checks.
package enum FuzzingSupport {
	package static func exercise(_ bytes: Span<UInt8>) {
		ParserFuzz.exercise(bytes)
	}
}
