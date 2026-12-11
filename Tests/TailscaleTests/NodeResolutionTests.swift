// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack
import Testing

@testable import Control
@testable import Tailscale

@Suite("Embedded MagicDNS lifecycle and public API", .timeLimit(.minutes(1)))
struct NodeResolutionTests {
	@Test("Resolution waits for the initial map and preserves the exact application hostname")
	func initialMap() async throws {
		let node = try TailscaleNode()
		let snapshot = try NetmapSnapshot.magicDNSFixture()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			defer { group.cancelAll() }
			group.addTask {
				let answer = try await node.resolve("PeEr1.TAIL-SCALE.ts.net.", family: .ipv6)
				#expect(answer.hostname == "PeEr1.TAIL-SCALE.ts.net.")
				#expect(answer.address.description == "fd7a:115c:a1e0::2")
				#expect(answer.endpoint(port: 443).port == 443)
				#expect(answer.endpoint(port: 443).address == answer.address)
			}
			while await node.pendingMapCount != 1 { await Task.yield() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: UserspaceStack())
					await owner.waitForStopRequest()
				}
			}
			try await group.next()
			await node.shutdown()
			try await group.waitForAll()
		}
	}

	@Test("Cached positive and negative answers follow current control snapshots")
	func cacheUpdates() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let original = try await node.resolve("peer2")
			for _ in 0..<3 {
				#expect(try await node.resolve("peer2") == original)
				await #expect(throws: NodeError.nameNotFound) { try await node.resolve("new-name") }
			}
			var snapshot = try NetmapSnapshot.nodeTestFixture()
			snapshot.peers[2]!.name = "new-name.example.ts.net."
			snapshot.peers[2]!.addresses = try [IPPrefixText("fd7a::42/128")]
			await node.receive(snapshot, stack: UserspaceStack())
			#expect(try await node.resolve("new-name").address.description == "fd7a::42")
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("peer2") }
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("new-name", family: .ipv4) }
			#expect(original.hostname == "peer2")
			#expect(original.address.description == "100.64.0.2")
			snapshot.peers = [:]
			await node.receive(snapshot, stack: UserspaceStack())
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("new-name") }
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("www.example.com") }
		}
	}

	@Test("Numeric addresses retain their spelling and respect the requested family")
	func literals() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let answer = try await node.resolve("FD7A:0:0:0:0:0:0:1")
			#expect(answer.hostname == "FD7A:0:0:0:0:0:0:1")
			#expect(answer.address.description == "fd7a::1")
			#expect(try await node.resolve("100.64.0.1", family: .ipv4).address.isIPv4)
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("fd7a::1", family: .ipv4) }
			for name in ["[fd7a::1]", "fd7a::1%eth0", "peer2:443", String(repeating: "x", count: 1024)] {
				await #expect(throws: NodeError.nameNotFound) { try await node.resolve(name) }
			}
		}
	}

	@Test("Address-only updates replace cached answers without affecting another node")
	func independentNodes() async throws {
		try await TailscaleNode.withLocalTestRuntime { first in
			try await TailscaleNode.withLocalTestRuntime { second in
				let retained = try await first.resolve("peer2")
				#expect(try await second.resolve("peer2") == retained)
				var snapshot = try NetmapSnapshot.nodeTestFixture()
				snapshot.peers[2]!.addresses = try [IPPrefixText("100.64.0.42/32")]
				await first.receive(snapshot, stack: UserspaceStack())
				#expect(try await first.resolve("peer2").address.description == "100.64.0.42")
				#expect(try await second.resolve("peer2") == retained)
			}
		}
	}

	@Test("Cancelling one pending lookup removes it without affecting another client")
	func cancellation() async throws {
		let node = try TailscaleNode()
		try await withThrowingTaskGroup(of: Void.self) { clients async throws(any Error) in
			defer { clients.cancelAll() }
			clients.addTask {
				let answer = try await node.resolve("peer2")
				#expect(answer.address.description == "100.64.0.2")
			}
			while await node.pendingMapCount != 1 { await Task.yield() }
			await withTaskGroup(of: Void.self) { cancelled in
				cancelled.addTask {
					await #expect(throws: NodeError.cancelled) { try await node.resolve("peer2") }
				}
				while await node.pendingMapCount != 2 { await Task.yield() }
				cancelled.cancelAll()
			}
			#expect(await node.pendingMapCount == 1)
			let snapshot = try NetmapSnapshot.nodeTestFixture()
			clients.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.receive(snapshot, stack: UserspaceStack())
					await owner.waitForStopRequest()
				}
			}
			try await clients.next()
			await node.shutdown()
			try await clients.waitForAll()
		}
		#expect(await node.pendingMapCount == 0)
	}

	@Test("Already-cancelled lookup rejects even a cached result")
	func cancelledCacheHit() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			_ = try await node.resolve("peer2")
			await withTaskGroup(of: Void.self) { group in
				group.cancelAll()
				group.addTask {
					await #expect(throws: NodeError.cancelled) { try await node.resolve("peer2") }
				}
			}
		}
	}

	@Test("Shutdown and authorization failure finish pending lookups", arguments: [false, true])
	func terminal(rejected: Bool) async throws {
		let node = try TailscaleNode()
		let expected: NodeError = rejected ? .authKeyRejected : .stopped
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: expected) { try await node.resolve("peer2") }
			}
			while await node.pendingMapCount != 1 { await Task.yield() }
			if rejected {
				await #expect(throws: expected) {
					try await node.run { _ throws(NodeError) in throw .authKeyRejected }
				}
			} else {
				await node.shutdown()
			}
		}
		#expect(await node.pendingMapCount == 0)
		await #expect(throws: expected) { try await node.resolve("100.64.0.1") }
	}
}
