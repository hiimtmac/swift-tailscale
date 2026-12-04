// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A received message. If truncatedLength is present, the rest of that datagram
/// was discarded and the value records its original length.
public struct UDPDatagram: Sendable, Equatable {
	public let payload: [UInt8]
	public let remote: SocketEndpoint
	public let truncatedLength: Int?

	package init(payload: [UInt8], remote: SocketEndpoint, truncatedLength: Int?) {
		self.payload = payload
		self.remote = remote
		self.truncatedLength = truncatedLength
	}
}
