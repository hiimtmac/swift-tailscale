// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package import enum Dataplane.DiscoAddress
import Disco
package import Transport

import struct Disco.Endpoint

extension PeerRuntime {
	/// Removal, reconfiguration and inactivity release pending transactions and
	/// routes in the same actor turn; no asynchronous result can reinstall them.
	func removeDiscoveryPeer(_ peer: PeerID) {
		guard pathPeers.removeValue(forKey: peer) != nil else { return }
		disco?.clear(peer)
		pathMayChange(peer, to: nil)
		selectedPaths.removeValue(forKey: peer)
		discoveryWake?.finish()
	}

	func clearPathDiscovery() {
		let peers = Array(pathPeers.keys)
		for peer in peers { removeDiscoveryPeer(peer) }
		if !peers.isEmpty { rebuildRoutes() }
		discoveryWake?.finish()
	}

	/// Go-informed divergence from the Rust schedule (D12, <doc:DirectPaths#Prompt-first-path>):
	/// a newly seen source is probed within the current round, and the first
	/// successful Pong for a peer without a direct path installs it at once.
	/// Rust waits for the next five-second boundary for both, which left an
	/// outside peer on DERP for up to two rounds after a NAT'd peer reached it.
	func recordDiscovery(_ result: borrowing DiscoExchangeResult) {
		for reply in result.pingReplies { pings[reply.request]?.yield(reply) }
		// DX6: a message signed with a peer's inactive disco key makes it active.
		for sender in result.senders where database.sawDiscoKey(sender.key, for: sender.peer) {
			activeDiscoKeyChanged(sender.peer)
		}
		let now = clock.now
		var wake = false
		var routesNeedRebuild = false
		for observation in result.observations where pathPeers[observation.peer] != nil {
			// DX5: a full table refuses new sources, which are then neither seen nor probed.
			guard case .added = pathPeers[observation.peer]!.noteSeen(observation.endpoint, at: now) else {
				continue
			}
			let path = pathPeers[observation.peer]!
			if path.round != nil, !path.probed.contains(observation.endpoint) {
				pathPeers[observation.peer]!.unprobed.insert(observation.endpoint)
				wake = true
			}
		}
		for pong in result.pongs {
			guard let path = pathPeers[pong.peer], let round = path.round,
				pong.discoveryRound == round, now < path.nextProbe
			else { continue }
			pathPeers[pong.peer]?.successes[pong.endpoint] = pong
			pathPeers[pong.peer]?.lastPong[pong.endpoint] = now
			// DX6: a Pong under the current key restores trust, as Go's Pong for
			// `bestAddr` refreshes `trustBestAddrUntil`. Any endpoint counts: a
			// better one replaces the selected path at the round's boundary.
			if untrustedDiscoPeers.remove(pong.peer) != nil { routesNeedRebuild = true }
			if selectedPaths[pong.peer] == nil { wake = true }
		}
		if routesNeedRebuild { rebuildRoutes() }
		if wake { discoveryWake?.finish() }
	}
}

extension PeerRuntime {
	/// Local interface and STUN endpoints share this publication path. A change
	/// wakes peers waiting for their first usable input; ongoing rounds keep the
	/// reference's periodic schedule.
	package func updateDiscoveryEndpoints(_ endpoints: [Control::Endpoint]) where Address == DiscoAddress {
		// CallMeMaybe carries only wire addresses, so this conversion intentionally
		// has no interface scope. Direct destinations below retain their scope.
		let values = endpoints.map { Endpoint(address: $0.address.ip.address, port: $0.address.port) }
		guard !stopped, values != discoveryEndpoints else { return }
		discoveryEndpoints = values
		discoveryWake?.finish()
	}

	/// Runs until its caller cancels or the peer runtime stops. I/O is a joined
	/// child, raced against configuration/activity changes and the next deadline.
	/// Send failures are handled by the supplied transport; unanswered probes
	/// expire normally. No socket or task outlives the caller's scope.
	package func runPathDiscovery(
		transport: UnderlayTransportID,
		send: @escaping @Sendable (PathDiscoveryDatagram) async -> Void,
		onError: @escaping @Sendable (PeerID, DiscoExchangeError) async -> Void = { _, _ in }
	) async throws(PeerRuntimeError) where Address == DiscoAddress {
		guard !discoveryStarted else { throw .alreadyStarted }
		guard !stopped else { throw .stopped }
		discoveryStarted = true
		defer {
			clearPathDiscovery()
			discoveryWake?.finish()
			discoveryWake = nil
		}
		while !Task.isCancelled, !stopped {
			// Install the wakeup before producing packets: changes during a send
			// finish this exact stream and cannot be lost before the following wait.
			let (updates, signal) = AsyncStream<Void>.makeStream()
			discoveryWake = signal
			let step = pathDiscoveryStep(transport: transport)
			let deadline = pathPeers.map { discoveryDeadline(for: $0.key, path: $0.value) }.min()
			let clock = self.clock
			let probedPeers = Set(pathPeers.keys)
			let outcome = await withTaskGroup(of: DiscoveryWake.self) { group in
				var sending = !step.packets.isEmpty || !step.failures.isEmpty
				if sending {
					group.addTask {
						for (peer, error) in step.failures {
							guard !Task.isCancelled else { return .cancelled }
							await onError(peer, error)
						}
						for packet in step.packets {
							guard !Task.isCancelled else { return .cancelled }
							await send(packet)
						}
						return .sent
					}
				}
				group.addTask {
					var iterator = updates.makeAsyncIterator()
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
				var wake: DiscoveryWake?
				while let event = await group.next() {
					switch event {
					case .sent:
						sending = false
					case .changed, .timer:
						// Finish this step's probes first: their endpoints are already marked
						// probed, so cancelling them (for example on the first Pong) left later
						// peers on DERP until the next round. Removal and shutdown still cancel.
						wake = wake ?? event
						if stopped || !probedPeers.isSubset(of: pathPeers.keys) { return event }
						if sending, case .changed = event {
							// Keep observing changes, so a later removal still cancels the sender.
							let (updates, signal) = AsyncStream<Void>.makeStream()
							discoveryWake = signal
							group.addTask {
								var iterator = updates.makeAsyncIterator()
								_ = await iterator.next()
								return .changed
							}
						}
					case .cancelled, .failed:
						return event
					}
					if !sending, let wake { return wake }
				}
				return wake ?? .cancelled
			}
			if case .failed(let error) = outcome { throw .clock(error) }
			if case .cancelled = outcome { throw .cancelled }
		}
		if stopped { throw .stopped }
		throw .cancelled
	}

	/// Synchronous state transition, also exercised directly by manual-clock
	/// tests. Only authenticated DiscoExchange results can populate successes.
	func pathDiscoveryStep(transport: UnderlayTransportID) -> PathDiscoveryStep where Address == DiscoAddress {
		var output = PathDiscoveryStep()
		guard !stopped else { return output }
		let now = clock.now
		let active = plane.activity.peers
		var routesChanged = false
		for peer in Array(pathPeers.keys) where !active.contains(peer) {
			removeDiscoveryPeer(peer)
			routesChanged = true
		}
		for peer in active.sorted(by: { $0.rawValue < $1.rawValue }) {
			guard let entry = database.get(.id(peer)) else { continue }
			let node = PeerNode(entry.node)
			var path = pathPeers[peer] ?? PeerPath<C>(nextProbe: now.advanced(by: .seconds(5)))
			let due = now >= path.nextProbe
			if !due, path.startedProbing {
				// Go-informed trust (D13): a selected direct path whose last Pong is older
				// than `directPathTrust` moves to DERP now, not at the next boundary. Its
				// stale success cannot re-adopt it; only a fresh Pong can.
				if let selected = selectedPaths[peer], case .udp(let endpoint) = selected.endpoint,
					let pong = path.lastPong[endpoint], now >= pong.advanced(by: Self.directPathTrust)
				{
					path.successes.removeValue(forKey: endpoint)
					pathMayChange(peer, to: nil)
					selectedPaths[peer] = nil
					routesChanged = true
				}
				// Between boundaries: adopt a first direct path and probe new sources
				// now. Lowest-RTT reselection and D9 withdrawal stay at the boundary.
				if selectedPaths[peer] == nil, let first = path.successes.values.min(by: { $0.latency < $1.latency }) {
					let route = UnderlayDestination(
						transport: first.transport,
						endpoint: DiscoAddress.udp(first.endpoint)
					)
					pathMayChange(peer, to: route)
					selectedPaths[peer] = route
					routesChanged = true
					path.heartbeatEndpoint = first.endpoint
					path.heartbeatAt = now.advanced(by: Self.directPathHeartbeat)
				}
				// Go's heartbeat: ping the selected, or just-withdrawn, endpoint every three
				// seconds while the peer is active, unless the boundary probes it first.
				if let target = path.heartbeatEndpoint, let round = path.round, let at = path.heartbeatAt,
					now >= at
				{
					path.heartbeatAt = now.advanced(by: Self.directPathHeartbeat)
					if now.duration(to: path.nextProbe) > .milliseconds(500) {
						do {
							if let packet = try disco?.ping(
								to: peer,
								endpoint: target,
								database: database,
								discoveryRound: round,
								deadline: path.nextProbe
							) {
								output.packets.append(
									PathDiscoveryDatagram(
										packet,
										to: .init(transport: transport, endpoint: .udp(target))
									)
								)
							}
							path.probed.insert(target)
						} catch {
							output.failures[peer] = error
						}
					}
				}
				if let round = path.round, !path.unprobed.isEmpty {
					do {
						for endpoint in path.unprobed where !path.probed.contains(endpoint) {
							if let packet = try disco?.ping(
								to: peer,
								endpoint: endpoint,
								database: database,
								discoveryRound: round,
								deadline: path.nextProbe
							) {
								output.packets.append(
									PathDiscoveryDatagram(
										packet,
										to: .init(transport: transport, endpoint: .udp(endpoint))
									)
								)
							}
							path.probed.insert(endpoint)
						}
					} catch {
						output.failures[peer] = error
					}
				}
				path.unprobed.removeAll()
				pathPeers[peer] = path
				continue
			}
			if due {
				// Tokio's Skip keeps the original phase; Delay would use now + 5.
				// Whole five-second periods suffice even for subsecond lateness.
				let elapsedSeconds = path.nextProbe.duration(to: now).components.seconds
				path.nextProbe = path.nextProbe.advanced(by: .seconds((elapsedSeconds / 5) * 5))
					.advanced(by: .seconds(5))
				path.collectSeen(at: now)
			}
			let usable =
				disco != nil && node.discoKey != nil && database.discoKey(for: peer) != nil
				&& !discoveryEndpoints.isEmpty
			guard path.startedProbing || usable else {
				pathPeers[peer] = path
				continue
			}
			// Approved D9 correction: absence is a result too. Recompute every
			// generation so both withdrawal and a new nonempty winner are published.
			let best = path.successes.values.min { $0.latency < $1.latency }
			let route = best.map {
				UnderlayDestination(transport: $0.transport, endpoint: DiscoAddress.udp($0.endpoint))
			}
			if selectedPaths[peer] != route {
				pathMayChange(peer, to: route)
				selectedPaths[peer] = route
				routesChanged = true
			}
			if let best { path.heartbeatEndpoint = best.endpoint }
			// A heartbeat needs the round started below. Armed without one, its
			// deadline stayed in the past and the discovery loop spun until the
			// next boundary.
			path.heartbeatAt =
				usable ? path.heartbeatEndpoint.map { _ in now.advanced(by: Self.directPathHeartbeat) } : nil
			path.lastPong = path.lastPong.filter { $0.value.duration(to: now) <= .seconds(30) }
			path.successes.removeAll(keepingCapacity: true)
			path.probed.removeAll(keepingCapacity: true)
			path.unprobed.removeAll()
			path.round = nil
			disco?.clear(peer)
			if usable {
				let round = nextDiscoveryRound
				nextDiscoveryRound += 1
				path.round = round
				path.startedProbing = true
				do {
					// DERP's coordinator address exists even while its transport is
					// unavailable. Like Rust's routing layer, drop that CMM but still
					// try known UDP candidates; relay availability is not a probe gate.
					if let region = node.derpRegion, let relay = derpTransports[region],
						let packet = try disco?.callMeMaybe(
							to: peer,
							endpoints: discoveryEndpoints.span,
							database: database
						)
					{
						output.packets.append(
							PathDiscoveryDatagram(
								packet,
								to: .init(transport: relay, endpoint: .relay(node.node.key))
							)
						)
					}
					var candidates = Set<Endpoint>()
					for control in node.node.endpoints {
						do {
							try candidates.insert(Endpoint(control: control))
						} catch {
							// An endpoint whose scope cannot resolve locally is not a probe candidate.
						}
					}
					candidates.formUnion(path.seen.keys)
					path.probed = candidates
					for endpoint in candidates {
						if let packet = try disco?.ping(
							to: peer,
							endpoint: endpoint,
							database: database,
							discoveryRound: round,
							deadline: path.nextProbe
						) {
							output.packets.append(
								PathDiscoveryDatagram(
									packet,
									to: .init(transport: transport, endpoint: .udp(endpoint))
								)
							)
						}
					}
				} catch {
					output.failures[peer] = error
				}
			}
			pathPeers[peer] = path
		}
		if routesChanged { rebuildRoutes() }
		return output
	}
}

extension PeerRuntime where Address == DiscoAddress {
	/// Go magicsock's `trustUDPAddrDuration` and `heartbeatInterval` (v1.104.5).
	static var directPathTrust: Duration { .milliseconds(6500) }
	static var directPathHeartbeat: Duration { .seconds(3) }

	/// The next instant this peer's discovery needs a step: its boundary, heartbeat
	/// or the selected path's trust expiry.
	func discoveryDeadline(
		for peer: PeerID,
		path: PeerPath<C>
	) -> C.Instant {
		var deadline = path.nextProbe
		if let heartbeat = path.heartbeatAt, heartbeat < deadline { deadline = heartbeat }
		if let selected = selectedPaths[peer], case .udp(let endpoint) = selected.endpoint,
			let pong = path.lastPong[endpoint]
		{
			let expiry = pong.advanced(by: Self.directPathTrust)
			if expiry < deadline { deadline = expiry }
		}
		return deadline
	}
}

private enum DiscoveryWake: Sendable {
	case sent
	case changed
	case timer
	case cancelled
	case failed(any Error)
}
