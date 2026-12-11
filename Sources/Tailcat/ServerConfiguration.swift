// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// How a ``Server`` listens. The configuration is a copyable value; the server
/// snapshots it at construction.
public struct ServerConfiguration: Sendable {
	/// The DERP region clients reach the server through, embedded in its
	/// address. `nil`, the default, uses the relay the server's ``Identity``
	/// records (``Identity/relay``), else ``RelaySelection/automatic``, which,
	/// like Go, picks the lowest-latency region of the map.
	public var relay: RelaySelection?
	/// The DERP map for ``RelaySelection/automatic`` and ``RelaySelection/region(id:)``.
	public var derpMapURL: String
	/// Whether the server requires a WireGuard pre-shared key, carried in its
	/// address. Disabling it produces shorter addresses compatible with Go
	/// tailcat clients v0.5.0 and earlier, but lets a DERP operator that sees the
	/// server's node key join the tunnel. Not recommended. `nil`, the default,
	/// follows the identity (``Identity/hasPresharedKey``), as Go's `serve --key`
	/// does; `true` generates a key when the identity has none.
	public var usesPresharedKey: Bool?
	/// Whether the server uses the experimental hybrid post-quantum
	/// (ML-KEM-768) WireGuard handshake, as Go Tailcat's `serve --hybrid`.
	/// Recorded traffic then stays confidential against a future quantum
	/// computer without relying on the address staying secret, and the address
	/// is shorter, with a 128-bit pre-shared key. Clients must support it: there
	/// is no fallback, and older clients reject the address. Experimental in Go.
	public var usesHybridHandshake: Bool
	/// Decides whether the client with this node public key (`nodekey:` text)
	/// may connect, when a client that is not connected announces itself. It
	/// may suspend, and at most one call per key runs at a time; a rejected
	/// client is asked about again when it retries, about once a second. `nil`
	/// allows every client. Admission only: use ``Server/disconnectClient(_:)``
	/// to drop a connected client.
	public var allowClient: (@Sendable (_ clientPublicKey: String) async -> Bool)?
	package var options = RuntimeOptions()

	public init(
		relay: RelaySelection? = nil,
		derpMapURL: String = defaultDERPMapURL,
		usesPresharedKey: Bool? = nil,
		usesHybridHandshake: Bool = false,
		allowClient: (@Sendable (_ clientPublicKey: String) async -> Bool)? = nil
	) {
		self.relay = relay
		self.derpMapURL = derpMapURL
		self.usesPresharedKey = usesPresharedKey
		self.usesHybridHandshake = usesHybridHandshake
		self.allowClient = allowClient
	}
}
