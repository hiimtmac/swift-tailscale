// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Split-DNS acceptance against the pinned Headscale fixture and a Go
// tailscaled peer, run only by scripts/interop/live.py run split-dns. The
// harness owns the topology: Headscale routes tailnet-dns.test to a resolver
// on the Go peer's tailnet address and subnet-dns.test to a resolver behind
// the peer's subnet route, and a trap on the host stub resolver's address
// denies and records every host lookup. It verifies from outside which
// resolver saw which name; this suite drives the node.
import NIOSSL
import PlatformFoundation
import Testing

@testable import Tailscale

@Suite("Split-DNS acceptance with pinned Headscale and Go", .timeLimit(.minutes(5)))
struct SplitDNSAcceptanceTests {
	static let environment = ProcessInfo.processInfo.environment

	@Test(.enabled(if: environment["SWIFT_TAILSCALE_SPLIT_DNS_DIR"] != nil))
	func acceptance() async throws {
		let directory = try #require(Self.environment["SWIFT_TAILSCALE_SPLIT_DNS_DIR"])
		let control = try #require(Self.environment["SWIFT_TAILSCALE_SPLIT_DNS_CONTROL"])
		let ca = try #require(Self.environment["SWIFT_TAILSCALE_SPLIT_DNS_CA"])
		let keyPath = try #require(Self.environment["SWIFT_TAILSCALE_SPLIT_DNS_AUTH"])
		let authKey = try String(contentsOf: URL(filePath: keyPath), encoding: .utf8).filter { !$0.isWhitespace }
		var configuration = Tailscale::NodeConfiguration(controlURL: control, hostname: "swift-dns", ephemeral: true)
		configuration.preferences.acceptsSubnetRoutes = true
		let node = try TailscaleNode(configuration: configuration, identity: NodeIdentity(), authKey: authKey)
		var result: [String: String] = [:]
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					try await owner.runNative(clock: ContinuousClock(), trustRoots: .file(ca))
				}
			}
			_ = try await node.selfNode()
			// The resolver on the Go peer's tailnet address, over tailnet UDP
			// once the peer's path is up.
			let clock = ContinuousClock()
			let start = clock.now
			result["tailnet"] = try await Self.eventually(within: .seconds(90)) {
				try await node.resolve("db.tailnet-dns.test", family: .ipv4).address.description
			}
			result["tailnet-seconds"] = "\((clock.now - start).components.seconds)"
			#expect(result["tailnet"] == "192.0.2.53")
			// A short name through control's search domain.
			result["search"] = try await node.resolve("db", family: .ipv4).address.description
			#expect(result["search"] == "192.0.2.53")
			// The resolver behind the peer's accepted subnet route.
			result["subnet"] = try await Self.eventually(within: .seconds(30)) {
				try await node.resolve("db.subnet-dns.test", family: .ipv4).address.description
			}
			#expect(result["subnet"] == "192.0.2.54")
			// A routed denial never falls back to the host resolver.
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("gone.tailnet-dns.test") }
			// A name no route covers goes to the host resolver, which the trap denies.
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("unrouted.example") }
			#expect(try await node.shutdown(timeout: .seconds(30)))
			try await group.waitForAll()
		}
		let encoded =
			"{"
			+ result.sorted { $0.key < $1.key }.map { "\"\($0.key)\":\"\($0.value)\"" }
			.joined(separator: ",") + "}"
		try encoded.write(toFile: directory + "/swift-result.json", atomically: true, encoding: .utf8)
	}

	/// Retries `body` until it succeeds or `limit` passes, then rethrows.
	static func eventually<R: Sendable>(
		within limit: Duration,
		_ body: () async throws -> R
	) async throws -> R {
		let clock = ContinuousClock()
		let deadline = clock.now + limit
		while true {
			do {
				return try await body()
			} catch {
				guard clock.now < deadline else { throw error }
				try await clock.sleep(for: .milliseconds(500))
			}
		}
	}
}
