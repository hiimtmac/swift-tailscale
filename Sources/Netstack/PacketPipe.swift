// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility
package import Transport
package import Tunnel

/// An ordered in-memory IP link. One send loop and one receive loop per endpoint
/// may overlap. No MTU truncation, byte copying or packet loss occurs in the pipe.
package struct PacketPipe: PacketTransport {
	package typealias Failure = NetstackError
	private let inbound: PacketPipeQueue
	private let outbound: PacketPipeQueue

	package static func unbounded() -> (Self, Self) {
		pair(capacity: nil)
	}

	package static func bounded(_ capacity: Int) -> (Self, Self) {
		precondition(capacity >= 0)
		return pair(capacity: capacity)
	}

	private static func pair(capacity: Int?) -> (Self, Self) {
		let first = PacketPipeQueue(capacity: capacity)
		let second = PacketPipeQueue(capacity: capacity)
		return (Self(inbound: first, outbound: second), Self(inbound: second, outbound: first))
	}

	package func send(_ packets: consuming UniqueArray<Packet>) async throws(NetstackError) {
		try await outbound.send(packets)
	}

	package func receive() async throws(NetstackError) -> UniqueArray<Packet>? {
		try await inbound.receive()
	}

	/// Finish both directions. Receivers drain accepted packets, then observe EOF.
	package func close() async {
		await outbound.close()
		await inbound.close()
	}

	func waitForReceiver() async {
		await inbound.waitForReceiver()
	}

	func waitForBackpressure() async {
		await outbound.waitForBackpressure()
	}
}
