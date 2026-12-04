// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
import Control
package import Dataplane
import PacketFilter
import RuntimeSupport
package import Transport
import Tunnel

extension PeerRuntime {
	/// The caller owns this scope. Removal, input changes and runtime shutdown
	/// cancel AND join its child operation. Operations must cooperate with native
	/// cancellation; route installation also checks the generation after an await.
	package func withPeerWork(
		_ peer: Transport::PeerID,
		operation: @escaping @Sendable (PeerWorkToken) async -> Void
	) async -> Bool {
		guard !stopped, !Task.isCancelled, let generation = generations[peer] else { return false }
		let token = PeerWorkToken(peer: peer, generation: generation, owner: self)
		let id = allocateWaiter()
		let (stream, continuation) = AsyncStream<Void>.makeStream()
		work[id] = (peer, continuation)
		defer { work.removeValue(forKey: id)?.end.finish() }
		let completed = await withTaskGroup(of: Bool.self) { group in
			group.addTask {
				await operation(token)
				return true
			}
			group.addTask {
				var iterator = stream.makeAsyncIterator()
				_ = await iterator.next()
				return false
			}
			defer { group.cancelAll() }
			return await group.next()!
		}
		return completed && !Task.isCancelled && isCurrent(token)
	}

	/// A scoped, latest-value subscription. Ending or cancelling the consumer
	/// releases its registration even when no further traffic arrives.
	package func observeActivity(
		_ consumeUpdates: @Sendable (AsyncStream<Set<Transport::PeerID>>) async -> Void
	) async {
		guard !stopped, !Task.isCancelled else { return }
		let id = allocateWaiter()
		let (stream, continuation) = AsyncStream<Set<Transport::PeerID>>.makeStream(
			bufferingPolicy: .bufferingNewest(1)
		)
		observers[id] = continuation
		continuation.yield(plane.activity.peers)
		defer { observers.removeValue(forKey: id)?.finish() }
		await consumeUpdates(stream)
	}

	/// Delivers the union of addresses whose relay/direct path changed since the
	/// previous callback, each with its current path: true when direct. Slow
	/// consumers coalesce changes without losing peers.
	package func observePathChanges(
		_ consumeChanges: @Sendable ([IPAddress: Bool]) async -> Void
	) async {
		guard !stopped, !Task.isCancelled else { return }
		let id = allocateWaiter()
		let (stream, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		var observer = PeerPathObserver(wake: continuation)
		// A subscription can start after discovery; reset existing direct peers too.
		for peer in selectedPaths.keys {
			if let entry = database.get(.id(peer)) {
				for address in entry.node.addresses { observer.pending[address.ip.address] = true }
			}
		}
		pathObservers[id] = observer
		if !observer.pending.isEmpty { continuation.yield() }
		defer { pathObservers.removeValue(forKey: id)?.wake.finish() }
		for await _ in stream {
			guard !Task.isCancelled else { break }
			let changes = pathObservers[id]!.pending
			pathObservers[id]!.pending.removeAll(keepingCapacity: true)
			if !changes.isEmpty { await consumeChanges(changes) }
		}
	}

	func pathMayChange(
		_ peer: Transport::PeerID,
		to route: UnderlayDestination<Address>?
	) {
		// nil selects the home relay. Switching between direct endpoints keeps state.
		guard (selectedPaths[peer] == nil) != (route == nil), !pathObservers.isEmpty,
			let entry = database.get(.id(peer))
		else { return }
		let direct = route != nil
		for id in pathObservers.keys {
			for address in entry.node.addresses { pathObservers[id]!.pending[address.ip.address] = direct }
			pathObservers[id]!.wake.yield()
		}
	}

	/// Owns the event timer until cancellation or a typed processing/clock error.
	/// Each wait races an injected-clock sleep against configuration/traffic wakeup;
	/// the losing child is joined before the next deadline is read.
	package func run(
		unixTime: @Sendable () -> Duration,
		send: @Sendable (borrowing PacketBatches<UnderlayDestination<Address>>) async -> Void
	) async throws(PeerRuntimeError) {
		guard !started else { throw .alreadyStarted }
		guard !stopped else { throw .stopped }
		started = true
		defer { shutdown() }
		while !Task.isCancelled {
			let output = try processEvents(unixTime: unixTime())
			let hasOutput = !output.batches.isEmpty
			if hasOutput { await send(output) }
			guard !Task.isCancelled else { throw .cancelled }
			let (stream, continuation) = AsyncStream<Void>.makeStream()
			timerWake = continuation
			let deadline = plane.nextDispatchRange?.end
			timerDeadline = deadline
			let clock = self.clock
			let outcome = await withTaskGroup(of: RuntimeWake.self) { group in
				group.addTask {
					var iterator = stream.makeAsyncIterator()
					_ = await iterator.next()
					return .changed
				}
				if let deadline {
					group.addTask {
						do {
							try await clock.sleep(until: deadline, tolerance: .zero)
							return .timer
						} catch is CancellationError {
							return .cancelled
						} catch {
							return .failed(error)
						}
					}
				}
				defer { group.cancelAll() }
				return await group.next()!
			}
			timerWake = nil
			timerDeadline = nil
			if case .failed(let error) = outcome { throw .clock(error) }
			if case .cancelled = outcome { throw .cancelled }
		}
		throw .cancelled
	}

	func shutdown() {
		stopped = true
		clearPathDiscovery()
		disco = nil
		timerWake?.finish()
		timerWake = nil
		for continuation in lookups.values { continuation.finish() }
		lookups.removeAll()
		for continuation in pings.values { continuation.finish() }
		pings.removeAll()
		for observer in pathObservers.values { observer.wake.finish() }
		for item in work.values { item.end.finish() }
		var ids: [Transport::PeerID] = []
		database.forEachPeer { id, _ in ids.append(id) }
		for id in ids {
			plane.wireguard.removePeer(Tunnel::PeerID(id.rawValue))
			plane.activity.remove(id)
			database.remove(.id(id))
		}
		generations.removeAll()
		selectedPaths.removeAll()
		derpTransports.removeAll()
		// Publishes the cleared exit routes before their subscriptions end.
		rebuildRoutes()
		for observer in exitRouteObservers.values { observer.finish() }
		plane.inboundOverlay.replaceRoutes(.init())
		plane.filter.clear()
		changed()
		for continuation in observers.values { continuation.finish() }
		observers.removeAll()
	}
}

private enum RuntimeWake: Sendable {
	case changed
	case timer
	case cancelled
	case failed(any Error)
}
