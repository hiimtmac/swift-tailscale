// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Apple 26 compatibility for Swift 6.4 standard-library APIs introduced in Apple 27.
//
// Consumers import this module and keep writing the native names. Without
// `APPLE_26_SUBSTITUTES` (Linux, Android, Wasm and other non-Apple platforms)
// each name is a typealias to the native standard-library declaration, so no
// representation or code path changes there. Apple platforms define the flag and
// receive the substitutes in this module. See docs/APPLE-26-COMPATIBILITY.md
// for the per-API inventory and retirement steps.

/// The implementation family compiled into this module.
package enum CompatibilityBackend: Sendable {
	/// Native standard-library declarations.
	case native
	/// Apple 26 substitutes.
	case substitutes

	package static var current: Self {
		#if APPLE_26_SUBSTITUTES
			.substitutes
		#else
			.native
		#endif
	}
}
