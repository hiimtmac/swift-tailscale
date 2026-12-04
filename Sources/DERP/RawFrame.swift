// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore

/// Owns a share of the receive buffer. Its body stays valid when the caller reuses the source.
/// NIO's copy-on-write storage avoids Rust's unconditional Vec copy during decoding.
package struct RawFrame: Sendable {
	package let header: Header
	private let storage: ByteBuffer

	init(
		header: Header,
		storage: consuming ByteBuffer
	) {
		self.header = header
		self.storage = storage
	}

	/// Internal owned share for an async packet handoff; NIO enforces CoW on mutation.
	var bodyBuffer: ByteBuffer { storage }

	/// Borrowed access cannot outlive this frame. No intermediate Array or Data is created.
	package var body: Span<UInt8> { storage.readableBytesUInt8Span }
}
