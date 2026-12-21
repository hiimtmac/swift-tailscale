// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOSSL
import PlatformFoundation
import Testing

@testable import Control
@testable import Tailscale

/// A client reaching a Go-hosted Tailscale Service (`make interop
/// SCENARIO=services`). The fixture runs Go's pinned testcontrol with a tagged
/// tsnet host whose `ListenService` serves a TCP echo on the Service's
/// addresses. Control puts those Tailscale addresses in the host's AllowedIPs
/// and names them with DNS extra records, as for any Service client, so this
/// node reaches them with its platform's default routes: on Linux and macOS
/// it does not accept subnet routes.
///
/// While this node stays up, the fixture also sends it control-to-node
/// requests as Go's `TestC2NPingRequest` does: `/echo` must return the
/// request body and an unregistered path Go's 400 `unknown c2n path`.
///
/// Then the fixture makes this node a Service host as it made the Go one, and
/// this node hosts that Service with a TCP echo through
/// ``TailscaleNode/withServiceListener(_:port:body:)``. The fixture checks
/// that control's `GET /vip-services` reply matches the hash in this node's
/// Hostinfo and that the Go client echoes through the Service's name and
/// both addresses.
@Suite("Tailscale Services with pinned testcontrol and Go", .timeLimit(.minutes(3)))
struct ServiceClientLiveTests {
	private struct Fixture: Decodable {
		let control: String
		let ca: String
		let name: String
		let port: UInt16
		let addresses: [String]
		let swiftService: String
		let swiftPort: UInt16

		enum CodingKeys: String, CodingKey {
			case control, ca, name, port, addresses
			case swiftService = "swift_service"
			case swiftPort = "swift_port"
		}
	}

	private struct SwiftHost: Decodable {
		let hostinfoHash: String
		let status: Int
		let contentType: String
		let body: String
		let goClient: [String]

		enum CodingKeys: String, CodingKey {
			case status, body
			case hostinfoHash = "hostinfo_hash"
			case contentType = "content_type"
			case goClient = "go_client"
		}
	}

	private struct C2NResult: Decodable, Equatable {
		let path: String
		let status: Int
		let body: String
	}

	@Test(.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_SERVICES_DIR"] != nil))
	func reachesGoHostedService() async throws {
		let directory = try #require(ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_SERVICES_DIR"])
		let fixture = try JSONDecoder().decode(
			Fixture.self,
			from: Data(contentsOf: URL(filePath: directory + "/services-ready.json"))
		)
		let addresses = try Set(fixture.addresses.map { try IPAddress($0) })
		let configuration = NodeConfiguration(
			controlURL: fixture.control,
			hostname: "swift-service-client",
			ephemeral: true
		)
		#if os(Linux) || os(macOS)
			#expect(!configuration.preferences.acceptsSubnetRoutes)
		#endif
		let node = try TailscaleNode(configuration: configuration, identity: NodeIdentity())
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					try await owner.runNative(clock: ContinuousClock(), trustRoots: .file(fixture.ca))
				}
			}
			// The extra records name both addresses; each family resolves to its own.
			let resolved = try await serviceStep(30, "resolve \(fixture.name)") {
				try await node.resolve(fixture.name, family: .ipv4).address
			}
			#expect(addresses.contains(resolved))
			let resolved6 = try await node.resolve(fixture.name, family: .ipv6).address
			#expect(addresses.contains(resolved6) && resolved6 != resolved)

			for target in [fixture.name] + fixture.addresses {
				let line = "swift-service-client \(target)\n"
				let reply = try await serviceStep(40, "echo through \(target)") {
					try await Self.echo(node, target: target, port: fixture.port, line: line)
				}
				#expect(reply == line)
				print("Services: echoed through \(target)")
			}
			let results = try await serviceStep(60, "c2n requests from control") {
				let path = directory + "/c2n.json"
				while !FileManager.default.fileExists(atPath: path) {
					try await ContinuousClock().sleep(for: .milliseconds(100))
				}
				return try JSONDecoder().decode([C2NResult].self, from: Data(contentsOf: URL(filePath: path)))
			}
			#expect(
				results == [
					C2NResult(path: "/echo", status: 200, body: "abc"),
					C2NResult(path: "/no-such-handler", status: 400, body: "unknown c2n path\n"),
				]
			)
			print("Services: answered c2n \(results.map(\.path))")

			let hosted = try await Self.host(node, fixture: fixture, directory: directory)
			let expected = [
				VIPService(name: fixture.swiftService, tcpPorts: [fixture.swiftPort...fixture.swiftPort], active: true)
			]
			#expect(hosted.status == 200 && hosted.contentType == "application/json")
			#expect(hosted.body == expected.c2nResponseJSON)
			#expect(hosted.hostinfoHash == expected.servicesHash)
			#expect(hosted.goClient.count == 3)
			print("Services: hosted \(fixture.swiftService) for the Go client through \(hosted.goClient)")
			// Go keeps a closed Service's entry, inactive.
			#expect(await node.serviceHosting.services == [VIPService(name: fixture.swiftService, active: false)])
			#expect(try await node.shutdown(timeout: .seconds(30)))
			try await group.waitForAll()
		}
		try "complete".write(toFile: directory + "/swift-done", atomically: true, encoding: .utf8)
	}

	/// Waits for control to tag this node, then serves an echo on the Swift
	/// Service until the fixture records its checks.
	private static func host(
		_ node: TailscaleNode,
		fixture: Fixture,
		directory: String
	) async throws -> SwiftHost {
		try await serviceStep(60, "tag from control") {
			while try await node.selfNode().tags.isEmpty {
				try await ContinuousClock().sleep(for: .milliseconds(100))
			}
		}
		return try await node.withServiceListener(fixture.swiftService, port: fixture.swiftPort) { listener in
			#expect(
				listener.fqdn == fixture.swiftService.dropFirst(4) + "."
					+ fixture.name.split(separator: ".", maxSplits: 1)[1]
			)
			let acceptor = listener.acceptor
			return try await withThrowingTaskGroup(of: SwiftHost?.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					while true {
						do {
							try await acceptor.withConnection { stream throws(NodeError) in
								while let bytes = try await stream.receive() { try await stream.writeAll(bytes) }
							}
						} catch {
							// A client's reset ends only its connection.
							if Task.isCancelled { throw error }
						}
					}
				}
				group.addTask {
					try await serviceStep(90, "the fixture's checks of the Swift Service") {
						let path = directory + "/swift-host.json"
						while !FileManager.default.fileExists(atPath: path) {
							try await ContinuousClock().sleep(for: .milliseconds(100))
						}
						return try JSONDecoder().decode(SwiftHost.self, from: Data(contentsOf: URL(filePath: path)))
					}
				}
				while let result = try await group.next() {
					if let result { return result }
				}
				throw CancellationError()
			}
		}
	}

	/// Sends `line` and reads until the echo of it is complete, retrying while
	/// the first path forms.
	private static func echo(
		_ node: TailscaleNode,
		target: String,
		port: UInt16,
		line: String
	) async throws -> String {
		let clock = ContinuousClock()
		var lastError: (any Error)?
		for _ in 0..<20 {
			do {
				return try await node.withTCPConnection(to: target, port: port) { stream throws(NodeError) in
					try await stream.writeAll(Array(line.utf8))
					var received: [UInt8] = []
					while received.count < line.utf8.count, let bytes = try await stream.receive() {
						received += bytes
					}
					return String(decoding: received, as: UTF8.self)
				}
			} catch {
				lastError = error
				try await clock.sleep(for: .milliseconds(500))
			}
		}
		throw lastError ?? CancellationError()
	}
}

private struct ServiceStepTimedOut: Error, CustomStringConvertible {
	let description: String
}

/// Runs one awaited step with its own deadline, so a stuck step names itself.
private func serviceStep<T: Sendable>(
	_ seconds: Int,
	_ step: String,
	_ body: @escaping @Sendable () async throws -> T
) async throws -> T {
	try await withThrowingTaskGroup(of: T?.self) { group in
		defer { group.cancelAll() }
		group.addTask { try await body() }
		group.addTask {
			try await ContinuousClock().sleep(for: .seconds(seconds))
			return nil
		}
		guard let result = try await group.next(), let value = result else {
			throw ServiceStepTimedOut(description: "\(step) did not happen within \(seconds) s")
		}
		return value
	}
}
