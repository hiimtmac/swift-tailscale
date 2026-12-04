// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Netstack

/// A unique byte stream borrowed within a connection scope. nil receive means
/// orderly EOF; reset throws. Sending and receiving can run in sibling tasks.
public struct TCPStream: ~Copyable, Sendable, NodeScopedSocket {
	let raw: Netstack::TCPStream
	let lifetime: SocketLifetime
	public let localEndpoint: SocketEndpoint
	public let remoteEndpoint: SocketEndpoint

	package init(_ raw: consuming Netstack::TCPStream, lifetime: SocketLifetime = .permanent) {
		self.lifetime = lifetime
		localEndpoint = SocketEndpoint(address: IPAddress(raw.localEndpoint.address), port: raw.localEndpoint.port)
		remoteEndpoint = SocketEndpoint(address: IPAddress(raw.remoteEndpoint.address), port: raw.remoteEndpoint.port)
		self.raw = raw
	}

	/// Reports endpoints other than the tunnel's, such as an IPv4 destination
	/// that Tailcat carries in the NAT64 prefix.
	package init(
		_ raw: consuming Netstack::TCPStream,
		localEndpoint: SocketEndpoint,
		remoteEndpoint: SocketEndpoint,
		lifetime: SocketLifetime = .permanent
	) {
		self.lifetime = lifetime
		self.localEndpoint = localEndpoint
		self.remoteEndpoint = remoteEndpoint
		self.raw = raw
	}

	public var sender: TCPStreamSender { TCPStreamSender(raw: raw.sender, lifetime: lifetime) }
	public var receiver: TCPStreamReceiver { TCPStreamReceiver(raw: raw.receiver, lifetime: lifetime) }

	/// Returns the number of bytes accepted into local buffering, possibly a
	/// prefix. writeAll repeats this operation until all bytes have been accepted.
	public borrowing func send(_ bytes: [UInt8]) async throws(NodeError) -> Int {
		try await sender.send(bytes)
	}

	public borrowing func writeAll(_ bytes: [UInt8]) async throws(NodeError) {
		try await sender.writeAll(bytes)
	}

	public borrowing func receive(maximumLength: Int? = nil) async throws(NodeError) -> [UInt8]? {
		try await receiver.receive(maximumLength: maximumLength)
	}

	/// Queue FIN after buffered data, retaining the receiving half of the stream.
	public borrowing func finishSending() async throws(NodeError) {
		try await sender.finishSending()
	}

	package consuming func close() async throws(NodeError) {
		await raw.close()
	}
}
