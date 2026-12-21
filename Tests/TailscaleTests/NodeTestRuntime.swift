// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
import Netstack
import Testing
import Tunnel

@testable import Tailscale

extension TailscaleNode {
	static func withLocalTestRuntime(
		snapshot: NetmapSnapshot? = nil,
		body: @Sendable (TailscaleNode) async throws(any Error) -> Void
	) async throws(any Error) {
		let node = try TailscaleNode()
		let snapshot = try snapshot ?? NetmapSnapshot.nodeTestFixture()
		// Names no tailnet route covers never reach the test host's resolver.
		await node.useHostAddressLookup { _ in nil }
		let stack = UserspaceStack()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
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
								while let packets = try await stack.receive() { try await stack.send(packets) }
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
