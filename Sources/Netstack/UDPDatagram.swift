// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// One whole message, or its requested prefix. Truncation consumes the remainder.
package struct UDPDatagram<Buffer: SocketReceiveBuffer & ~Copyable>: ~Copyable, Sendable {
	package var payload: Buffer
	package let remote: UDPEndpoint
	/// Original length when a maximum receive length discarded trailing bytes.
	package let truncatedLength: Int?

	init(
		payload: consuming Buffer,
		remote: UDPEndpoint,
		truncatedLength: Int?
	) {
		self.payload = payload
		self.remote = remote
		self.truncatedLength = truncatedLength
	}
}
