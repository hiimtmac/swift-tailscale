// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import Keys
import NIOCore
import Noise

extension ParserFuzz {
	package static func controlNoise(_ input: Span<UInt8>) {
		var rx = ControlRecordCodec<ControlRx>(cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)))
		var source = ByteBuffer()
		source.writeBytes(input.bytes)
		do {
			while let plain = try rx.decode(from: &source, atEOF: true) {
				precondition(plain.readableBytes <= 4077)
			}
		} catch {}

		// Roundtrip arbitrary plaintext through valid framing as well as hostile input.
		let payload = input.extracting(..<min(8192, input.count))
		var tx = ControlRecordCodec<ControlTx>(cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)))
		var receiver = ControlRecordCodec<ControlRx>(
			cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7))
		)
		var wire = ByteBuffer()
		try! tx.encode(payload, into: &wire)
		var offset = 0
		while let plain = try! receiver.decode(from: &wire, atEOF: true) {
			equal(
				plain.readableBytesUInt8Span,
				payload.extracting(offset..<(offset + plain.readableBytes))
			)
			offset += plain.readableBytes
		}
		precondition(offset == payload.count)

		// Exercise framing on every input. Only a correctly framed response needs
		// a pending handshake; this avoids doing X25519 for every malformed header.
		do {
			try ControlNoiseHandshake.validateResponseFraming(input)
			let server = try MachinePrivateKey(bytes: InlineArray(repeating: 9))
			let machineKey = try MachinePrivateKey(bytes: InlineArray(repeating: 7))
			let handshake = try ControlNoiseHandshake(
				machineKey: machineKey,
				controlKey: server.publicKey,
				version: 130
			)
			_ = try handshake.finish(response: input, machineKey: machineKey)
		} catch {}
	}
}
