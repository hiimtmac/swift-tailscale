// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// One owned line: two eight-byte hex columns, then ASCII and a newline.
/// ASCII output needs one byte per character, with at most 69 bytes per line.
package struct HexdumpLine: Sendable {
	var storage = InlineArray<69, UInt8>(repeating: 0x20)
	var length = 0

	package var bytes: Span<UInt8> {
		storage.span.extracting(first: length)
	}

	/// Allocates string storage only when text is requested by the caller.
	package var text: String {
		var result = ""
		result.reserveCapacity(length)
		append(to: &result)
		return result
	}

	/// Appends this line's ASCII text without an intermediate per-line string.
	func append(to string: inout String) {
		let view = bytes
		#if APPLE_26_SUBSTITUTES
			for index in view.indices {
				let byte = view[index]
				string.unicodeScalars.append(Unicode.Scalar(byte))
			}
		#else
			for byte in view {
				string.unicodeScalars.append(Unicode.Scalar(byte))
			}
		#endif
	}
}
