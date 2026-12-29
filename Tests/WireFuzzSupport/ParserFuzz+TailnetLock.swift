// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import TailnetLock

// Go v1.106.3 tka/fuzz_test.go: decoding untrusted messages must never trap. A
// decoded message must also re-encode stably, because its hash identifies it.
extension ParserFuzz {
	static func tailnetLock(_ bytes: Span<UInt8>) {
		do throws(TailnetLockError) {
			let update = try AUM(serialized: bytes)
			let encoded = update.serialized()
			guard let again = try? AUM(serialized: encoded.span) else {
				preconditionFailure("a re-encoded update must decode")
			}
			precondition(again.serialized() == encoded && again.hash == update.hash)
			_ = update.weight(in: update.state ?? LockState())
			try update.validate()
		} catch {}
		do throws(TailnetLockError) {
			let signature = try NodeKeySignature(serialized: bytes)
			let encoded = signature.serialized()
			guard let again = try? NodeKeySignature(serialized: encoded.span) else {
				preconditionFailure("a re-encoded signature must decode")
			}
			precondition(again.serialized() == encoded)
			precondition(again.signatureDigest == signature.signatureDigest)
		} catch {}
	}
}
