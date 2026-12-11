// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An unauthenticated encrypted wrapper: header, 16-byte tag, then ciphertext.
/// Inspecting this view does not authenticate it. Native callers use CryptoBox.open.
@usableFromInline
package struct Packet: ~Escapable {
	@usableFromInline
	package static let minimumByteCount = Header.byteCount + 16
	@usableFromInline
	let bytes: Span<UInt8>

	@_lifetime(copy bytes)
	package init(_ bytes: Span<UInt8>) throws(WireError) {
		guard bytes.count >= Self.minimumByteCount else { throw .tooShort }
		guard Header.isDiscoMessage(bytes) else { throw .wrongMagic }
		self.bytes = bytes
	}

	@inlinable
	package var header: Header { try! Header(bytes) }
	@inlinable
	package var tag: Span<UInt8> {
		@_lifetime(copy self)
		get { bytes.extracting(Header.byteCount..<Self.minimumByteCount) }
	}
	@inlinable
	package var ciphertext: Span<UInt8> {
		@_lifetime(copy self)
		get { bytes.extracting(Self.minimumByteCount...) }
	}

	/// Adds a wrapper to already sealed tag+ciphertext bytes; this performs no encryption.
	package static func write(
		header: Header,
		sealedBody: Span<UInt8>,
		to output: inout OutputSpan<UInt8>
	) throws(WireError) {
		guard sealedBody.count >= 16 else { throw .tooShort }
		let (size, overflow) = Header.byteCount.addingReportingOverflow(sealedBody.count)
		guard !overflow else { throw .sizeOverflow }
		try output.requireCapacity(size)
		try header.write(to: &output)
		output.appendBytes(sealedBody)
	}
}
