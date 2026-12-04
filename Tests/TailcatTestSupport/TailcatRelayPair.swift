// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Tailcat

/// Tailcat endpoints for tests in packages outside core: a server and a client
/// joined through an in-process relay with direct UDP paths off, so tests need
/// no network, DERP server or Go peer.
public enum TailcatRelayPair {
	static let region = RelayRegion(regionID: 900, nodes: [RelayNode(hostName: "relay.invalid")])

	/// A relay configuration for a client whose identity has the public key.
	public typealias Configure = @Sendable (_ publicKey: String) -> ClientConfiguration

	/// Runs a server and a client of it around `body`, then shuts both down and
	/// joins them. The client's rendezvous happens on its first connection.
	public static func run<R: Sendable>(
		_ body: @Sendable (Server, Client) async throws -> R
	) async throws -> R {
		try await run { server, client, _ in try await body(server, client) }
	}

	/// As ``run(_:)``, also giving the relay configuration for more clients of
	/// the server, keyed by their identities' public keys.
	public static func run<R: Sendable>(
		_ body: @Sendable (Server, Client, _ configuration: @escaping Configure) async throws -> R
	) async throws -> R {
		let hub = RelayHub()
		let configure: Configure = { publicKey in
			var configuration = ClientConfiguration()
			configuration.options.connectRelay = hub.connector(for: publicKey)
			configuration.options.directPaths = false
			return configuration
		}
		let serverIdentity = Identity()
		var configuration = ServerConfiguration(relay: .custom(region))
		configuration.options.connectRelay = hub.connector(for: serverIdentity.publicKey)
		configuration.options.directPaths = false
		let server = Server(configuration: configuration, identity: serverIdentity)
		return try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try await server.run() }
			do {
				let clientIdentity = Identity()
				let client = try await Client(
					address: server.address,
					configuration: configure(clientIdentity.publicKey),
					identity: clientIdentity
				)
				group.addTask { try await client.run() }
				let result = try await body(server, client, configure)
				await client.shutdown()
				await server.shutdown()
				try await group.waitForAll()
				return result
			} catch {
				group.cancelAll()
				throw error
			}
		}
	}
}
