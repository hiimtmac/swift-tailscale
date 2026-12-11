// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import BART
@testable import Control
@testable import Netstack

import Synchronization
@testable import Tailscale

/// Stops the loopback from delivering packets, as if every peer vanished at once.
final class PacketGate: Sendable {
	private let closed = Atomic<Bool>(false)

	func close() { closed.store(true, ordering: .relaxed) }
	var isClosed: Bool { closed.load(ordering: .relaxed) }
}

// A real core TCP stack with packet loopback. No OS TCP socket or embedded NIO
// channel participates. Encrypted direct/DERP acceptance is a separate fixture.
enum BridgeNodeFixture {
	/// `forwarded` is signalled for each batch the loopback forwards, so a test can
	/// observe that a dial has started without a wall-clock wait.
	static func withNode(
		hostname: String? = nil,
		forwarded: AsyncStream<Void>.Continuation? = nil,
		gate: PacketGate? = nil,
		body: @Sendable (TailscaleNode) async throws(any Error) -> Void
	) async throws(any Error) {
		let node = try TailscaleNode()
		var identity = Control::Node()
		identity.id = 1
		if let hostname { identity.name = hostname }
		identity.addresses = try [IPPrefixText("100.64.0.1/32"), IPPrefixText("fd7a::1/128")]
		let snapshot = NetmapSnapshot(node: identity)
		let stack = UserspaceStack()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await withTaskGroup(of: Void.self) { services in
						defer { services.cancelAll() }
						services.addTask {
							await owner.runService(.stack) { try await stack.run(clock: ContinuousClock()) }
						}
						services.addTask {
							await owner.runService(.forwarding) {
								while let packets = try await stack.receive() {
									forwarded?.yield()
									if gate?.isClosed == true { continue }
									try await stack.send(packets)
								}
							}
						}
						do throws(NetstackError) {
							try await stack.setAddresses(snapshot.node!.addresses.map(\.prefix.address))
							await owner.receive(snapshot, stack: stack)
							await owner.publishAuthorization(.authorized)
							await owner.waitForStopRequest()
						} catch {
							await owner.fail(.socket(error))
						}
					}
				}
			}
			_ = try await node.authorization()
			try await body(node)
			await node.shutdown()
			try await group.waitForAll()
		}
	}
}
