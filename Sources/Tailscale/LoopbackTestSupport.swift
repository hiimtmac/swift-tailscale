// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
import Netstack

import Synchronization

/// Stops the loopback from delivering packets, as if every peer vanished at once.
@_spi(TestSupport) public final class LoopbackPacketGate: Sendable {
	private let closed = Atomic<Bool>(false)

	public init() {}
	public func close() { closed.store(true, ordering: .relaxed) }
	public var isClosed: Bool { closed.load(ordering: .relaxed) }
}

// A real core TCP stack with packet loopback. No OS TCP socket or embedded NIO
// channel participates. Encrypted direct/DERP acceptance is a separate fixture.
@_spi(TestSupport) public enum LoopbackTestSupport {
	/// `forwarded` is signalled for each batch the loopback forwards, so a test can
	/// observe that a dial has started without a wall-clock wait. `restart` replaces
	/// the runtime once, when signalled, with one whose node has `addresses`, as a
	/// new login can.
	public static func withNode(
		hostname: String? = nil,
		addresses: [String] = ["100.64.0.1/32", "fd7a::1/128"],
		forwarded: AsyncStream<Void>.Continuation? = nil,
		gate: LoopbackPacketGate? = nil,
		restart: (signal: AsyncStream<Void>, addresses: [String])? = nil,
		body: @Sendable (TailscaleNode) async throws(any Error) -> Void
	) async throws(any Error) {
		let node = try TailscaleNode()
		var identity = Control::Node()
		identity.id = 1
		if let hostname { identity.name = hostname }
		identity.addresses = try addresses.map { try IPPrefixText($0) }
		let snapshot = NetmapSnapshot(node: identity)
		if let restart { identity.addresses = try restart.addresses.map { try IPPrefixText($0) } }
		let replacement = NetmapSnapshot(node: identity)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await serve(owner, snapshot, restart: restart?.signal, forwarded: forwarded, gate: gate)
					guard await owner.restarting else { return }
					await owner.endRestart()
					await serve(owner, replacement, restart: nil, forwarded: forwarded, gate: gate)
				}
			}
			_ = try await node.authorization()
			try await body(node)
			await node.shutdown()
			try await group.waitForAll()
		}
	}

	/// Runs one stack until the node stops or `restart` is signalled.
	private static func serve(
		_ owner: TailscaleNode,
		_ snapshot: NetmapSnapshot,
		restart: AsyncStream<Void>?,
		forwarded: AsyncStream<Void>.Continuation?,
		gate: LoopbackPacketGate?
	) async {
		let stack = UserspaceStack()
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
				await withTaskGroup(of: Void.self) { end in
					end.addTask { await owner.waitForStopRequest() }
					if let restart {
						end.addTask {
							for await _ in restart {
								await owner.beginRestart()
								return
							}
							// The signal ended unused or this task was cancelled.
							await owner.waitForStopRequest()
						}
					}
					await end.next()
					end.cancelAll()
				}
			} catch {
				await owner.fail(.socket(error))
			}
		}
		await stack.close()
	}
}
