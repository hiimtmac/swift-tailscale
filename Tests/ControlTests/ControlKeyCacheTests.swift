// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Audit P9: the control key survives reconnects; only a protocol rejection drops it.
import Keys
import Testing

@testable import Control
@testable import ControlNative

@Suite("Control key cache")
struct ControlKeyCacheTests {
	@Test("Transport failures keep the key; a Noise or HTTP rejection drops it")
	func invalidation() {
		let cache = ControlKeyCache()
		#expect(cache.value == nil)
		var bytes = InlineArray<32, UInt8>(repeating: 0)
		bytes[0] = 1
		let key = MachinePublicKey(bytes: bytes)
		cache.store(key)
		for kept in [RegistrationError.transport, .timedOut, .cancelled, .rateLimited(retryAfter: .seconds(1))] {
			cache.invalidate(after: kept)
			#expect(cache.value == key, "\(kept)")
		}
		cache.invalidate(after: .noise)
		#expect(cache.value == nil)
		cache.store(key)
		cache.invalidate(after: .httpStatus(403))
		#expect(cache.value == nil)
	}
}
