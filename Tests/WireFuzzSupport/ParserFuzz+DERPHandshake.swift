// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP
import Keys
import NIOCore

extension ParserFuzz {
	/// Exercise both unauthenticated framing and the JSON reached after successful authentication.
	package static func derpHandshake(_ input: Span<UInt8>) {
		let bytes = input.extracting(..<min(input.count, 65_535))
		do { _ = try ServerInfoPayload.decode(bytes) } catch {}
		// The shared framing oracle and unit tests cover wrong initial types. Spend
		// cryptographic setup on the server-key prefix so packet/JSON corpora do not
		// pay for an unrelated X25519 public-key derivation on every replay.
		guard !bytes.isEmpty, bytes[0] == FrameType.serverKey.rawValue else { return }
		let key = try! NodeKeyPair(bytes: InlineArray(repeating: 2))
		var state = ClientHandshake(keyPair: key)
		var source = ByteBuffer()
		source.writeBytes(bytes.bytes)
		do {
			if try state.receiveServerKey(from: &source, atEOF: true) {
				var output = ByteBuffer()
				try state.makeClientInfo(to: &output)
				precondition(!state.canSend)
				try state.clientInfoSent()
				precondition(state.canSend && state.serverInfo == nil)
				_ = try state.receiveServerInfo(from: &source, atEOF: true)
				precondition(state.phase == .authenticated && state.serverInfo != nil)
			}
		} catch {
			precondition(state.phase == .failed && !state.canSend && state.serverInfo == nil)
		}
	}
}
