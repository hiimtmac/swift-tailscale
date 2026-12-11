// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The five-byte DERP header, with its length represented in host byte order.
package struct Header: Equatable, Sendable {
	package static let byteCount = 5
	package let type: FrameType
	/// Body bytes only; the five-byte header is excluded.
	package let length: UInt32

	package init(validated bytes: RawSpan) {
		precondition(bytes.byteCount >= Self.byteCount)
		type = FrameType(rawValue: bytes.load(fromByteOffset: 0, as: UInt8.self))
		length = bytes.load(fromByteOffset: 1, as: UInt32.self).bigEndian
	}
}
