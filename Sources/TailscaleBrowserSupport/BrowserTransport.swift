// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Serialization
import SerializationJSON

@JSONSerializable @JSONDeserializable
struct BrowserControlKey {
	let publicKey: String
}

@MainActor
func requireBrowser(
	_ condition: Bool,
	_ message: String
) throws(BrowserHostFailure) {
	if !condition { throw BrowserHostFailure(message: message) }
}

/// Reads exactly `count` bytes. Each host read asks only for what is still
/// missing, so bytes of the next message stay buffered for its reader;
/// WebSocket message boundaries carry no meaning on these streams.
@MainActor
func browserReadExactly(
	_ handle: Int,
	count: Int
) async throws(BrowserHostFailure) -> [UInt8] {
	var result: [UInt8] = []
	result.reserveCapacity(count)
	while result.count < count {
		let remaining = count - result.count
		let bytes = try await BrowserCoreHost.transport.read(handle, maximum: remaining)
		try requireBrowser(!bytes.isEmpty, "Premature browser stream EOF")
		try requireBrowser(bytes.count <= remaining, "Read bound exceeded")
		result.append(contentsOf: bytes)
	}
	return result
}
