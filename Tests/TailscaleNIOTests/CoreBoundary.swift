// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tailscale

// Compiled in root tests and linked into the external framework proof package.
// An adapter can borrow the public owner without exposing Netstack SPI.
enum CoreBoundary {
	static func exchange(
		_ stream: borrowing TCPStream,
		bytes: [UInt8]
	) async throws(NodeError) -> [UInt8]? {
		try await stream.writeAll(bytes)
		try await stream.finishSending()
		return try await stream.receive(maximumLength: 1024)
	}
}
