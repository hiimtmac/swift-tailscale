// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Testing

@testable import Noise

@Suite("TS2021 pinned Rust ciphertext")
struct ControlNoiseReferenceTests {
	@Test(
		"Record bytes, nonce carries and chunk boundaries",
		arguments: controlNoiseRustRecords.indices
	)
	func records(index: Int) throws {
		let row = controlNoiseRustRecords[index]
		let payload = (0..<row.count).map { UInt8(truncatingIfNeeded: $0 * 17 + 3) }
		var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: row.nonce)
		var wire = ByteBuffer()
		try tx.encode(payload.span, into: &wire)
		#expect(wire == ByteBuffer(bytes: controlNoiseHex(row.wire)))
		var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: row.nonce)
		var decoded = ByteBuffer()
		while let part = try rx.decode(from: &wire) { decoded.writeImmutableBuffer(part) }
		#expect(decoded == ByteBuffer(bytes: payload))
	}
}
