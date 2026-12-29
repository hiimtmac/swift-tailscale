// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import DataplaneNative
import Keys
import Netstack

@testable import Control
@testable import Tailscale

/// A runtime with a scripted control session in place of the network. It runs
/// until stopped or restarted, then holds its teardown at `teardown`.
actor FakeNodeRuntime: RunnableNodeServices {
	nonisolated let control = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
	nonisolated let session: FakeControlSession
	let nodeKey: NodePublicKey
	let expiredKey: ExpiredNodeKey?
	private let teardown: NodeShutdownGate
	private(set) var restartReason: NodeRestart?
	private let restarts: (stream: AsyncStream<Void>, continuation: AsyncStream<Void>.Continuation) =
		AsyncStream.makeStream()
	private let preferences: (stream: AsyncStream<Void>, continuation: AsyncStream<Void>.Continuation) =
		AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1))

	init(
		identity: borrowing NodeIdentity,
		expiredKey: ExpiredNodeKey?,
		session: FakeControlSession,
		teardown: NodeShutdownGate
	) {
		nodeKey = identity.nodeKey
		self.expiredKey = expiredKey
		self.session = session
		self.teardown = teardown
	}

	func run(node: TailscaleNode) async throws(NodeError) {
		let session = session
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(ControlLifecycleError) {
					try await self.control.run(
						clock: ContinuousClock(),
						connect: { () throws(RegistrationError) in session },
						onAuthorization: { _ in await node.publishAuthorization(.authorized) },
						onUpdate: { _ in true }
					)
				} catch {
					// Cancelled with this runtime.
				}
			}
			group.addTask { await node.publishPreferences(on: self.preferences.stream, to: self.control) }
			for await _ in restarts.stream {}
			group.cancelAll()
		}
		await teardown.wait()
	}

	func waitUntilConnected() async {
		while await control.active == nil { await Task.yield() }
	}

	func restart(_ reason: NodeRestart) {
		restartReason = restartReason ?? reason
		restarts.continuation.finish()
	}

	nonisolated func publishPreferences() { preferences.continuation.yield() }
	nonisolated func advertiseServices(hash: String) {}
	func ping(controlID: Int64, timeout: Duration) async throws(NodeError) -> DiscoPingReply? { nil }
	func currentPath(controlID: Int64) async throws(NodeError) -> DiscoPingPath? { nil }
	func apply(_ preferences: NodePreferences) async {}
	func networkMeasurement() async throws(NodeError) -> NodeNetworkMeasurement { throw .stopped }
	func droppedInboundPackets() async -> UInt64 { 0 }
}

/// Accepts every registration, and answers logouts and updates once their gate opens.
actor FakeControlSession: ControlSessionTransport {
	let logoutGate: NodeShutdownGate?
	let updateGate: NodeShutdownGate?
	private(set) var logouts = 0
	private(set) var updates: [MapRequest] = []

	init(logoutGate: NodeShutdownGate? = nil, updateGate: NodeShutdownGate? = nil) {
		self.logoutGate = logoutGate
		self.updateGate = updateGate
	}

	func register(followup: String?) -> RegisterResponse {
		var response = RegisterResponse()
		response.machineAuthorized = true
		return response
	}

	func poll(
		request: MapRequest,
		onUpdate: @Sendable (MapResponse, NetmapSnapshot) async -> Bool
	) async throws(MapPollingError) {
		do { try await Task.sleep(for: .seconds(3600)) } catch { throw .cancelled }
	}

	func update(request: MapRequest) async {
		updates.append(request)
		await updateGate?.wait()
	}

	func logout() async {
		logouts += 1
		await logoutGate?.wait()
	}

	func close() {}
}

/// The runtimes a node started, in order.
actor FakeNodeRuntimes {
	private(set) var all: [FakeNodeRuntime] = []

	func append(_ runtime: FakeNodeRuntime) { all.append(runtime) }

	func waitFor(_ count: Int) async -> FakeNodeRuntime {
		while all.count < count { await Task.yield() }
		return all[count - 1]
	}
}
