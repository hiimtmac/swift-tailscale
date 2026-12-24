// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Port-mapping acceptance against a Go tailscaled peer, run only by
// scripts/interop/live.py run port-mapping. The harness owns the topology: both
// nodes sit behind routers that randomize every flow's port and drop unsolicited
// packets, and this node's router offers one mapping service at a time. It
// verifies from outside that each mapping carried traffic and was released.
import NIOSSL
import PlatformFoundation
import Testing

@testable import Tailscale

@Suite("Port mapping acceptance with a NAT gateway and Go", .timeLimit(.minutes(5)))
struct PortMappingAcceptanceTests {
	static let environment = ProcessInfo.processInfo.environment

	@Test(.enabled(if: environment["SWIFT_TAILSCALE_PORT_MAPPING_DIR"] != nil))
	func acceptance() async throws {
		let directory = try #require(Self.environment["SWIFT_TAILSCALE_PORT_MAPPING_DIR"])
		var paths: [String: String] = [:]
		for mode in ["none", "off", "pmp", "pcp", "upnp"] {
			try mode.write(toFile: directory + "/mode", atomically: true, encoding: .utf8)
			paths[mode] = try await path(mode: mode)
		}
		let encoded = "{" + paths.map { "\"\($0.key)\":\"\($0.value)\"" }.joined(separator: ",") + "}"
		try encoded.write(toFile: directory + "/swift-result.json", atomically: true, encoding: .utf8)
	}

	/// Runs a new node and describes its path to the Go peer: the first direct
	/// one, or the relay when none appears in 20 seconds without a mapping.
	private func path(mode: String) async throws -> String {
		let control = try #require(Self.environment["SWIFT_TAILSCALE_PORT_MAPPING_CONTROL"])
		let ca = try #require(Self.environment["SWIFT_TAILSCALE_PORT_MAPPING_CA"])
		let keyPath = try #require(Self.environment["SWIFT_TAILSCALE_PORT_MAPPING_AUTH"])
		let peer = try IPAddress(#require(Self.environment["SWIFT_TAILSCALE_PORT_MAPPING_PEER"]))
		let authKey = try String(contentsOf: URL(filePath: keyPath), encoding: .utf8).filter { !$0.isWhitespace }
		var configuration = Tailscale::NodeConfiguration(
			controlURL: control,
			hostname: "swift-\(mode)",
			ephemeral: true
		)
		// The gateway offers NAT-PMP here, but the application has turned mapping off.
		if mode == "off" { configuration.mapsPorts = false }
		let maps = mode != "none" && mode != "off"
		let node = try TailscaleNode(configuration: configuration, identity: NodeIdentity(), authKey: authKey)
		return try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					try await owner.runNative(clock: ContinuousClock(), trustRoots: .file(ca))
				}
			}
			_ = try await node.selfNode()
			let clock = ContinuousClock()
			// The relay answers first; its reply proves both nodes are connected.
			_ = try await SplitDNSAcceptanceTests.eventually(within: .seconds(60)) { try await node.ping(peer) }
			let deadline = clock.now + .seconds(maps ? 40 : 20)
			var path = "none"
			while clock.now < deadline {
				// Path discovery follows application traffic: the peer answers this
				// connection attempt, whose port is closed.
				_ = try? await node.withTCPConnection(to: SocketEndpoint(address: peer, port: 9)) { _ in }
				switch try await node.ping(peer).path {
				case .direct(let endpoint): path = "direct \(endpoint)"
				case .relay(let region): path = "relay \(region)"
				}
				if path.hasPrefix("direct") { break }
				try await clock.sleep(for: .milliseconds(500))
			}
			#expect(path.hasPrefix(maps ? "direct" : "relay"), "\(mode): \(path)")
			#expect(try await node.shutdown(timeout: .seconds(30)))
			try await group.waitForAll()
			return path
		}
	}
}
