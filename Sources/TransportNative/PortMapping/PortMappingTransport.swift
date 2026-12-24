// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore

/// The network access port mapping needs, so tests can script a gateway.
package protocol PortMappingTransport: Sendable {
	typealias Datagram = AddressedEnvelope<ByteBuffer>

	/// Sends `requests` from one new UDP socket and collects the replies.
	///
	/// Returns when `duration` has passed, or once `isComplete` accepts the
	/// replies so far and `settling` has passed since the first one. A datagram
	/// that cannot be sent counts as lost.
	func exchange(
		_ requests: [Datagram],
		for duration: Duration,
		settling: Duration,
		until isComplete: @escaping @Sendable ([Datagram]) -> Bool
	) async -> [Datagram]

	/// Sends one datagram without waiting for a reply. Completes even when the
	/// calling task is cancelled, so shutdown can release a mapping.
	func send(_ datagram: Datagram) async

	/// Makes one HTTP request on its own connection, or returns nil when it
	/// fails or takes longer than `timeout`.
	func response(
		to request: PortMappingHTTPRequest,
		timeout: Duration
	) async -> PortMappingHTTPResponse?

	/// Makes one HTTP request, giving up after a second. Like `send(_:)`, it
	/// completes despite task cancellation, so shutdown can release a mapping.
	func deliver(_ request: PortMappingHTTPRequest) async -> PortMappingHTTPResponse?
}

package struct PortMappingHTTPRequest: Sendable {
	package let url: UPnPURL
	/// The quoted `SOAPAction` header and body of a control request; nil for a GET.
	package let action: (header: String, body: [UInt8])?
}

package struct PortMappingHTTPResponse: Sendable {
	package let status: Int
	package let body: [UInt8]

	package init(
		status: Int,
		body: [UInt8]
	) {
		self.status = status
		self.body = body
	}
}
