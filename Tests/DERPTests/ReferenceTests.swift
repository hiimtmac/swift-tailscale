// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP
import NIOCore
import Testing

@Suite("DERP pinned Rust differential cases")
struct ReferenceTests {
	@Test("Shared framing behavior matches Rust; Go departures remain explicit")
	func reference() throws {
		var count = 0
		for line in derpReferenceCases.split(separator: "\n") {
			let fields = line.split(separator: "|")
			let type = UInt8(fields[0])!
			let length = UInt32(fields[1])!
			let available = Int(fields[2])!
			let prefix = Int(fields[3])!
			var header = ByteBuffer(bytes: [type])
			header.writeInteger(length)
			var input = ByteBuffer(bytes: [0xaa, 0xbb, 0xcc])
			input.moveReaderIndex(forwardBy: 3)
			input.writeBytes(header.readableBytesView.prefix(prefix))
			let body = (0..<available).map { UInt8(truncatingIfNeeded: $0 * 31 + 7) }
			if prefix == 5 { input.writeBytes(body) }
			let before = input
			var status = "pending"
			var checksum = 0
			do throws(FrameError) {
				if let frame = try Codec.decode(from: &input) {
					status = "frame"
					#expect(frame.header.type.rawValue == type)
					#expect(frame.header.length == length)
					#expect(derpArray(frame.body) == Array(body.prefix(Int(length))))
					for i in frame.body.indices { checksum += Int(frame.body[i]) }
					var output = ByteBuffer()
					try Codec.encode(type: frame.header.type, body: frame.body.bytes, to: &output)
					#expect(
						Array(output.readableBytesView)
							== Array(before.readableBytesView.prefix(5 + Int(length)))
					)
				}
			} catch {
				status = "error"
				#expect(error == .frameTooLarge(length: UInt64(length), maximum: 1 << 20))
				#expect(input == before)
			}
			let consumed = input.readerIndex - before.readerIndex
			let knownType = (1...10).contains(type) || (16...21).contains(type)
			if prefix < 5 || (knownType && length <= 65_536) {
				#expect(status == fields[4])
				#expect(consumed == Int(fields[5])!)
				#expect(checksum == Int(fields[6])!)
			} else {
				// Rust rejects these before examining body completeness. Go permits extension
				// types and larger bodies; a client will later ignore unknown messages.
				#expect(fields[4] == "error")
				let expected = length > 1 << 20 ? "error" : available < Int(length) ? "pending" : "frame"
				#expect(status == expected)
				#expect(consumed == (expected == "frame" ? 5 + Int(length) : 0))
			}
			#expect(input.readableBytes == before.readableBytes - consumed)
			count += 1
		}
		#expect(count == 3097)
	}
}
