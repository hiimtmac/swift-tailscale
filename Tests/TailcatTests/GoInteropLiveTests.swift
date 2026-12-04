// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Live interop with pinned Go Tailcat e00cdde. scripts/interop/live.py run tailcat
// starts a local derper and the Go peer (Validation/Interop/TailcatReference/peer)
// and runs these tests with the environment below.

import Keys
import NIOSSL
import PlatformFoundation
import Tailscale
import Testing

@testable import Tailcat

private let environment = ProcessInfo.processInfo.environment

/// The directory the interop script shares with the Go peer.
private var interopDirectory: String? { environment["SWIFT_TAILCAT_INTEROP_DIR"] }

@Suite("Go Tailcat live interop", .timeLimit(.minutes(2)))
struct GoInteropLiveTests {
	static var derpOnly: Bool { environment["SWIFT_TAILCAT_DERP_ONLY"] == "1" }

	static func options(directory: String) -> RuntimeOptions {
		var options = RuntimeOptions()
		options.trustRoots = .file(directory + "/ca.crt")
		options.directPaths = !derpOnly
		return options
	}

	/// The local DERP map the script serves, if any.
	static var derpMapURL: String? { environment["SWIFT_TAILCAT_DERP_MAP_URL"] }
	/// Go Tailcat's experimental hybrid post-quantum handshake (`serve --hybrid`).
	static var hybrid: Bool { environment["SWIFT_TAILCAT_HYBRID"] == "1" }

	/// With a served DERP map the server picks its region as Go's default
	/// does (fetch, then lowest latency); otherwise it uses the region directly.
	static func relay() throws -> RelaySelection {
		try derpMapURL == nil ? .custom(region()) : .automatic
	}

	static func region() throws -> RelayRegion {
		let derp = try #require(environment["SWIFT_TAILCAT_DERP_PORT"].flatMap(Int64.init))
		let stun = environment["SWIFT_TAILCAT_STUN_PORT"].flatMap(Int64.init) ?? -1
		return RelayRegion(
			regionID: 900,
			regionCode: "local",
			nodes: [
				RelayNode(
					name: "900a",
					// The proxy interop names the relay so that it is not exempt
					// from proxying (Go never proxies localhost or loopback).
					hostName: environment["SWIFT_TAILCAT_DERP_HOST"] ?? "localhost",
					ipv4: "127.0.0.1",
					ipv6: "none",
					stunPort: stun,
					derpPort: derp,
					insecureForTests: true
				)
			]
		)
	}

	/// Polls `condition` every 250 ms until it holds or `limit` passes.
	static func eventually(
		_ limit: Duration,
		_ condition: @Sendable () async -> Bool
	) async -> Bool {
		let clock = ContinuousClock()
		let deadline = clock.now.advanced(by: limit)
		while clock.now < deadline {
			if await condition() { return true }
			try? await Task.sleep(for: .milliseconds(250))
		}
		return await condition()
	}

	@Test(
		"Swift client to Go server",
		.enabled(if: environment["SWIFT_TAILCAT_INTEROP_MODE"] == "swift-client")
	)
	func swiftClient() async throws {
		let directory = try #require(interopDirectory)
		// With a served DERP map, use the short form `tailcat serve` prints by
		// default, which names only the region ID and needs the map.
		let file = Self.derpMapURL == nil ? "/go-address" : "/go-short-address"
		let address = try String(contentsOf: URL(filePath: directory + file), encoding: .utf8)
		var configuration = ClientConfiguration(derpMapURL: Self.derpMapURL ?? defaultDERPMapURL)
		configuration.options = Self.options(directory: directory)
		let client = try Client(address: address, configuration: configuration)
		let (reply, direct) = try await withThrowingTaskGroup(of: (String, Bool)?.self) { group in
			group.addTask {
				do {
					try await client.run()
				} catch {
					print("Swift client run ended: \(error)")
					throw error
				}
				return nil
			}
			let reply = try await client.withTCPConnection(port: 80) { stream in
				try await stream.writeAll(Array("swift".utf8))
				try await stream.finishSending()
				return try await String(decoding: readAll(stream), as: UTF8.self)
			}
			let server = try NodePublicKey(
				text: ConnectionInfo(parsing: Address(text: address)).serverPublicKey.description
			)
			let direct = await Self.eventually(Self.derpOnly ? .seconds(3) : .seconds(20)) {
				await client.runtime.usesDirectPath(to: server)
			}
			await client.shutdown()
			try await group.waitForAll()
			return (reply, direct)
		}
		let hybrid = try ConnectionInfo(parsing: Address(text: address)).hybrid
		try "reply=\(reply)\npath=\(direct ? "direct" : "relay")\nhybrid=\(hybrid ? 1 : 0)\n".write(
			to: URL(filePath: directory + "/swift-client-result"),
			atomically: true,
			encoding: .utf8
		)
		#expect(reply == "go got: swift")
		#expect(direct == !Self.derpOnly)
		#expect(hybrid == Self.hybrid)
	}

	@Test(
		"Go client to Swift server",
		.enabled(if: environment["SWIFT_TAILCAT_INTEROP_MODE"] == "swift-server")
	)
	func swiftServer() async throws {
		let directory = try #require(interopDirectory)
		var configuration = try ServerConfiguration(
			relay: Self.relay(),
			derpMapURL: Self.derpMapURL ?? defaultDERPMapURL
		)
		configuration.options = Self.options(directory: directory)
		configuration.usesHybridHandshake = Self.hybrid
		let server = Server(configuration: configuration)
		let (request, client, direct) = try await withThrowingTaskGroup(of: (String, String?, Bool)?.self) { group in
			group.addTask {
				do {
					try await server.run()
				} catch {
					print("Swift server run ended: \(error)")
					throw error
				}
				return nil
			}
			let address = try await server.address
			try address.write(to: URL(filePath: directory + "/swift-address.tmp"), atomically: true, encoding: .utf8)
			try FileManager.default.moveItem(
				atPath: directory + "/swift-address.tmp",
				toPath: directory + "/swift-address"
			)
			let (request, client) = try await server.withTCPListener(port: 80) { listener in
				try await listener.withConnection { stream in
					let request = try await String(decoding: readAll(stream), as: UTF8.self)
					try await stream.writeAll(Array("swift got: \(request)".utf8))
					try await stream.finishSending()
					return await (request, server.clientPublicKey(for: stream.remoteEndpoint))
				}
			}
			let key = try client.map { try NodePublicKey(text: $0) }
			let direct = await Self.eventually(Self.derpOnly ? .seconds(3) : .seconds(20)) {
				guard let key else { return false }
				return await server.runtime.usesDirectPath(to: key)
			}
			// Let the Go client finish its path check and drain before shutdown.
			_ = await Self.eventually(.seconds(30)) {
				FileManager.default.fileExists(atPath: directory + "/go-client-done")
			}
			await server.shutdown()
			try await group.waitForAll()
			return (request, client, direct)
		}
		try "request=\(request)\nclient=\(client ?? "")\npath=\(direct ? "direct" : "relay")\n".write(
			to: URL(filePath: directory + "/swift-server-result"),
			atomically: true,
			encoding: .utf8
		)
		#expect(request == "go")
		#expect(client != nil)
		#expect(direct == !Self.derpOnly)
	}
}
