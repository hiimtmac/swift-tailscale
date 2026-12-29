// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import Keys
import Netstack
import PlatformFoundation
import Synchronization
import Testing

@testable import Control
@testable import Tailscale

/// What `logout()` promises when it returns, and what a cancelled preference
/// update leaves behind, with the network replaced by `FakeNodeRuntime`.
@Suite("Logout and preference publication", .timeLimit(.minutes(1)))
struct NodeLogoutTests {
	private struct Fixture {
		let node: TailscaleNode
		let path: String
		let machineKey: String
		let nodeKey: String
		let saved: SavedKeys
		let runtimes = FakeNodeRuntimes()
		let session: FakeControlSession
		let teardown = NodeShutdownGate()

		func run() async throws(NodeError) {
			try await node.run { owner throws(NodeError) in try await owner.runFake(self.runtimes, session, teardown) }
		}

		func identity() async throws -> (machine: String, node: String) {
			let identity = try await NodeIdentity(keyFile: path)
			return (identity.machinePublicKey, identity.nodePublicKey)
		}
	}

	/// Node keys given to `onIdentityChange`.
	private final class SavedKeys: Sendable {
		let keys = Mutex<[String]>([])
	}

	private func withFixture(
		session: FakeControlSession = FakeControlSession(),
		_ body: (Fixture) async throws -> Void
	) async throws {
		let directory = URL(filePath: ".build/logout-\(UUID().uuidString)", directoryHint: .isDirectory)
		try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
		defer { try? FileManager.default.removeItem(at: directory) }
		let path = directory.appending(path: "identity.json").path
		let identity = try await NodeIdentity(keyFile: path)
		let (machineKey, nodeKey) = (identity.machinePublicKey, identity.nodePublicKey)
		let saved = SavedKeys()
		let node = try TailscaleNode(identity: identity, authKey: "tskey") { identity in
			let key = identity.nodePublicKey
			saved.keys.withLock { $0.append(key) }
		}
		try await body(
			Fixture(node: node, path: path, machineKey: machineKey, nodeKey: nodeKey, saved: saved, session: session)
		)
	}

	@Test("Logout returns with the new identity saved and the old login gone, before teardown and despite shutdown")
	func immediateShutdown() async throws {
		try await withFixture { fixture in
			let node = fixture.node
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask { try await fixture.run() }
				await fixture.runtimes.waitFor(1).waitUntilConnected()
				#expect(try await node.authorization() == .authorized)
				// The old runtime's teardown is held at its gate throughout.
				try await node.logout()
				let saved = try await fixture.identity()
				#expect(saved.machine == fixture.machineKey)
				#expect(saved.node != fixture.nodeKey)
				#expect(fixture.saved.keys.withLock { $0 } == [saved.node])
				#expect(await node.authKey == nil)
				// Late publications of the retiring runtime change nothing.
				await node.publishAuthorization(.authorized)
				try await node.receive(.nodeTestFixture(), stack: UserspaceStack())
				#expect(await node.state.authorization == nil)
				#expect(await node.snapshot == nil)
				group.addTask {
					await #expect(throws: NodeError.stopped) { try await node.authorization() }
				}
				while await node.pendingAuthorizationCount == 0 { await Task.yield() }
				group.addTask { await node.shutdown() }
				while await node.state.phase == .running { await Task.yield() }
				await fixture.teardown.open()
				try await group.waitForAll()
			}
			#expect(await fixture.runtimes.all.count == 1)
			#expect(fixture.saved.keys.withLock { $0.count } == 1)
		}
	}

	@Test("The next runtime logs in with the new identity and without the auth key")
	func replacement() async throws {
		try await withFixture { fixture in
			await fixture.teardown.open()
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask { try await fixture.run() }
				await fixture.runtimes.waitFor(1).waitUntilConnected()
				try await fixture.node.logout()
				let second = await fixture.runtimes.waitFor(2)
				await second.waitUntilConnected()
				#expect(second.expiredKey == nil)
				#expect(try await fixture.identity().node == second.nodeKey.description)
				#expect(try await fixture.node.authorization() == .authorized)
				await fixture.node.shutdown()
				try await group.waitForAll()
			}
		}
	}

	@Test("An expired key's Tailnet Lock signature reaches the runtime that replaces it")
	func expirySignature() async throws {
		try await withFixture { fixture in
			await fixture.teardown.open()
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask { try await fixture.run() }
				let first = await fixture.runtimes.waitFor(1)
				await first.waitUntilConnected()
				await first.restart(.nodeKeyExpired(signature: [1, 2, 3]))
				let second = await fixture.runtimes.waitFor(2)
				#expect(second.expiredKey?.publicKey == first.nodeKey)
				#expect(second.expiredKey?.signature == [1, 2, 3])
				#expect(second.nodeKey != first.nodeKey)
				await second.waitUntilConnected()
				await fixture.node.shutdown()
				try await group.waitForAll()
			}
		}
	}

	@Test(
		"Once control accepts a logout, neither shutdown nor a cancelled caller loses the new identity",
		arguments: ["shutdown", "cancel", "both"]
	)
	func interrupted(by interruption: String) async throws {
		let gate = NodeShutdownGate()
		try await withFixture(session: FakeControlSession(logoutGate: gate)) { fixture in
			let node = fixture.node
			await fixture.teardown.open()
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask { try await fixture.run() }
				await fixture.runtimes.waitFor(1).waitUntilConnected()
				try await withThrowingTaskGroup(of: Void.self) { logout in
					logout.addTask { try await node.logout() }
					// A second call joins the same logout.
					logout.addTask { try await node.logout() }
					while await gate.waitingCount < 2 { await Task.yield() }
					if interruption != "cancel" {
						group.addTask { await node.shutdown() }
						while await node.state.phase == .running { await Task.yield() }
					}
					if interruption != "shutdown" { logout.cancelAll() }
					await gate.open()
					#if APPLE_26_SUBSTITUTES
						// Without the cancellation shield a cancelled caller may throw;
						// the run scope then saves the identity.
						while let result = await logout.nextResult() {
							if case .failure(let error) = result {
								#expect(interruption != "shutdown" && error as? NodeError == .cancelled)
							}
						}
					#else
						try await logout.waitForAll()
						#expect(try await fixture.identity().node != fixture.nodeKey)
					#endif
				}
				await node.shutdown()
				try await group.waitForAll()
			}
			#expect(try await fixture.identity().node != fixture.nodeKey)
			#expect(fixture.saved.keys.withLock { $0.count } == 1)
		}
	}

	@Test("A new identity that cannot be saved fails both the logout and the node")
	func failedSave() async throws {
		try await withFixture { fixture in
			await fixture.teardown.open()
			await withTaskGroup(of: Void.self) { group in
				group.addTask {
					await #expect(throws: NodeError.identityWrite) { try await fixture.run() }
				}
				await fixture.runtimes.waitFor(1).waitUntilConnected()
				try? FileManager.default.removeItem(at: URL(filePath: fixture.path).deletingLastPathComponent())
				await #expect(throws: NodeError.identityWrite) { try await fixture.node.logout() }
			}
			#expect(fixture.saved.keys.withLock { $0.isEmpty })
			#expect(await fixture.runtimes.all.count == 1)
		}
	}

	@Test("A preference update cancelled in the queue still reaches control, with every field it changed")
	func cancelledPreferences() async throws {
		let gate = NodeShutdownGate()
		try await withFixture(session: FakeControlSession(updateGate: gate)) { fixture in
			let node = fixture.node
			await fixture.teardown.open()
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask { try await fixture.run() }
				let runtime = await fixture.runtimes.waitFor(1)
				await runtime.waitUntilConnected()
				group.addTask { try await node.setHostname("one") }
				while await fixture.session.updates.isEmpty { await Task.yield() }
				await withTaskGroup(of: Void.self) { cancelled in
					cancelled.addTask {
						await #expect(throws: NodeError.cancelled) {
							try await node.updatePreferences {
								$0.hostname = "two"
								$0.exitNodeID = "stable-2"
							}
						}
					}
					while await runtime.control.pendingUpdateCount == 0 { await Task.yield() }
					cancelled.cancelAll()
				}
				// A reconnect now would register with both.
				#expect(await runtime.control.registrationHostInfo?.hostname == "two")
				#expect(await runtime.control.registrationHostInfo?.exitNodeId == "stable-2")
				await gate.open()
				// Nothing else asks for an update: the runtime sends it itself.
				while await fixture.session.updates.last?.hostInfo?.hostname != "two" { await Task.yield() }
				#expect(await fixture.session.updates.last?.hostInfo?.exitNodeId == "stable-2")
				await node.shutdown()
				try await group.waitForAll()
			}
		}
	}
}

extension TailscaleNode {
	fileprivate func runFake(
		_ runtimes: FakeNodeRuntimes,
		_ session: FakeControlSession,
		_ teardown: NodeShutdownGate
	) async throws(NodeError) {
		try await withRecording(runtimes) { created throws(NodeError) in
			try await self.runReplacingRuntimes { identity, expiredKey in
				let runtime = FakeNodeRuntime(
					identity: identity,
					expiredKey: expiredKey,
					session: session,
					teardown: teardown
				)
				created.yield(runtime)
				return runtime
			}
		}
	}

	/// Moves runtimes from the synchronous factory into `runtimes`.
	private func withRecording(
		_ runtimes: FakeNodeRuntimes,
		_ body: (AsyncStream<FakeNodeRuntime>.Continuation) async throws(NodeError) -> Void
	) async throws(NodeError) {
		let (created, continuation) = AsyncStream<FakeNodeRuntime>.makeStream()
		let failure: NodeError? = await withTaskGroup(of: Void.self) { group in
			group.addTask { for await runtime in created { await runtimes.append(runtime) } }
			defer { continuation.finish() }
			do throws(NodeError) {
				try await body(continuation)
				return nil
			} catch {
				return error
			}
		}
		if let failure { throw failure }
	}
}
