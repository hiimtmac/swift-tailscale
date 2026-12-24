// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Service listeners, after tailscale.com v1.106.3 tsnet/tsnet_test.go
// (`TestListenService`, `TestListenServiceClose`) without a control server:
// the live `services` scenario covers control and Go clients.
import BART
@testable import Control
@testable import ControlNative
@testable import DataplaneNative
import Netstack
import Synchronization
import Testing

@testable import Tailscale

@Suite("Tailscale Service listeners", .timeLimit(.minutes(1)))
struct ServiceListenerTests {
	static let serviceAddress = IPAddress.v4([100, 120, 0, 7])

	static func taggedFixture() throws -> NetmapSnapshot {
		var snapshot = try NetmapSnapshot.nodeTestFixture()
		snapshot.node!.tags = ["tag:service"]
		return snapshot
	}

	@Test("Invalid names, port 0 and untagged nodes are refused")
	func refused() async throws {
		try await TailscaleNode.withLocalTestRuntime { node throws(any Error) in
			for name in ["echo", "svc:", "svc:-a", "svc:a_b", "svc:a.b"] {
				await #expect(throws: SocketScopeError<Never>.operation(.invalidServiceName)) {
					try await node.withServiceListener(name, port: 80) { _ in }
				}
			}
			await #expect(throws: SocketScopeError<Never>.operation(.invalidAddress)) {
				try await node.withServiceListener("svc:echo", port: 0) { _ in }
			}
			// Go's ErrUntaggedServiceHost.
			await #expect(throws: SocketScopeError<Never>.operation(.untaggedServiceHost)) {
				try await node.withServiceListener("svc:echo", port: 80) { _ in }
			}
			#expect(await node.serviceHosting.services.isEmpty)
		}
	}

	@Test("A listener advertises its port while open and accepts on the Service address")
	func listenAndAccept() async throws {
		try await TailscaleNode.withLocalTestRuntime(snapshot: Self.taggedFixture()) { node throws(any Error) in
			let stack = try #require(await node.stack)
			let local = try await node.selfNode()
			try await stack.setAddresses(
				[local.ipv4Address!.raw, local.ipv6Address!.raw],
				services: [Self.serviceAddress: "svc:echo"]
			)
			try await node.withServiceListener("svc:echo", port: 7000) { listener in
				#expect(listener.service == "svc:echo" && listener.port == 7000)
				#expect(listener.fqdn == "echo.example.ts.net")
				#expect(
					await node.serviceHosting.services == [
						VIPService(name: "svc:echo", tcpPorts: [7000...7000], active: true)
					]
				)
				// One handler per port, as Go's "a Service handler already exists".
				await #expect(throws: SocketScopeError<Never>.operation(.servicePortInUse)) {
					try await node.withServiceListener("svc:echo", port: 7000) { _ in }
				}
				let acceptor = listener.acceptor
				try await withThrowingTaskGroup(of: Void.self) { group in
					group.addTask {
						try await acceptor.withConnection { stream in
							#expect(
								stream.localEndpoint
									== SocketEndpoint(address: IPAddress(Self.serviceAddress), port: 7000)
							)
							#expect(stream.remoteEndpoint.address == local.ipv4Address)
							try await stream.writeAll([7, 8])
							try await stream.finishSending()
						}
					}
					try await node.withTCPConnection(
						to: SocketEndpoint(address: IPAddress(Self.serviceAddress), port: 7000)
					) { stream in
						var received: [UInt8] = []
						while let bytes = try await stream.receive() { received += bytes }
						#expect(received == [7, 8])
					}
					try await group.waitForAll()
				}
			}
			// Go keeps a closed Service's serve entry, so control sees it inactive.
			#expect(await node.serviceHosting.services == [VIPService(name: "svc:echo", active: false)])
		}
	}

	@Test("A cancelled listener scope still withdraws its Service from control")
	func cancelledScopeWithdraws() async throws {
		try await TailscaleNode.withLocalTestRuntime(snapshot: Self.taggedFixture()) { node throws(any Error) in
			let services = HashRecordingServices()
			await node.installServices(services)
			let (opened, open) = AsyncStream<Void>.makeStream()
			await withTaskGroup(of: Void.self) { group in
				group.addTask {
					// The scope ends by cancellation, so its withdrawal must not
					// depend on the cancelled task reaching control.
					try? await node.withServiceListener("svc:echo", port: 7000) { _ in
						open.yield()
						try await Task.sleep(for: .seconds(60))
					}
				}
				for await _ in opened { break }
				group.cancelAll()
			}
			let active = [VIPService(name: "svc:echo", tcpPorts: [7000...7000], active: true)]
			let inactive = [VIPService(name: "svc:echo", active: false)]
			#expect(services.advertised.withLock { $0 } == [active.servicesHash, inactive.servicesHash])
		}
	}
}

/// Records the Services hashes the node hands its runtime.
private actor HashRecordingServices: NodeServices {
	nonisolated let control = ControlLifecycle(request: MapRequest())
	nonisolated let advertised = Mutex<[String]>([])

	func ping(controlID: Int64, timeout: Duration) async throws(NodeError) -> DiscoPingReply? { nil }
	func currentPath(controlID: Int64) async throws(NodeError) -> DiscoPingPath? { nil }
	func apply(_ preferences: NodePreferences) async {}
	func networkMeasurement() async throws(NodeError) -> NodeNetworkMeasurement { throw .stopped }
	func restart(_ reason: NodeRestart) {}
	func droppedInboundPackets() async -> UInt64 { 0 }
	nonisolated func advertiseServices(hash: String) { advertised.withLock { $0.append(hash) } }
	nonisolated func publishPreferences() {}
}

extension TailscaleNode {
	fileprivate func installServices(_ services: any NodeServices) {
		self.services = services
	}
}
