// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import DERP
import Keys
import NIOCore

extension BrowserTailnetSession {
	static func openRegion(
		_ region: DerpRegion,
		key: consuming NodeKeyPair,
		preferred: Bool
	) async throws(BrowserHostFailure) -> BrowserRelaySession {
		for url in BrowserRelayPolicy.urls(region).prefix(8) {
			try requireBrowser(!Task.isCancelled, "Relay setup cancelled")
			do {
				return try await BrowserRelaySession.open(url: url, key: key.clone(), preferred: preferred)
			} catch {
				// Try the other verified endpoints in this authoritative region.
			}
		}
		throw BrowserHostFailure(message: "No verified endpoint in relay region is reachable")
	}

	func requestRelay(_ id: Int) {
		guard directory.snapshot.derpMap?.regions[id] != nil, !desiredRelays.contains(id) else { return }
		if desiredRelays.count >= configuration.maximumConnections + 1 {
			let active = activeRelayRegions
			guard let idle = desiredRelays.sorted().first(where: { !active.contains($0) }) else { return }
			withdrawRelay(idle)
		}
		desiredRelays.insert(id)
		relayActivity[id] = clock.now
		relaySignal.yield()
		eventWake?.finish()
	}

	private var activeRelayRegions: Set<Int> {
		var needed: Set<Int> = [homeRegion]
		for destination in destinations.values {
			if let peer = directory.snapshot.peers[destination.peer.id], peer.key == destination.peer.key,
				let region = BrowserRelayPolicy.peerRegion(peer),
				directory.snapshot.derpMap?.regions[region] != nil
			{
				needed.insert(region)
			}
		}
		return needed
	}

	private func withdrawRelay(_ id: Int) {
		desiredRelays.remove(id)
		relayActivity.removeValue(forKey: id)
		relayRevisions[id, default: 0] += 1
		relays.removeValue(forKey: id)?.stop()
	}

	var nextRelayExpiry: BrowserClock.Instant? {
		let active = activeRelayRegions
		return relayActivity.filter { !active.contains($0.key) }
			.map { $0.value.advanced(by: .seconds(10)) }.min()
	}

	func reconcileRelays() {
		var needed = activeRelayRegions
		// Keep the established non-home relay for FIN/ACK traffic and the
		// native ten-second peer-activity grace. Idle regions can be evicted
		// early for an admitted connection when the browser budget is full.
		for id in relayActivity.keys.sorted() where needed.count < configuration.maximumConnections + 1 {
			if directory.snapshot.derpMap?.regions[id] != nil,
				let last = relayActivity[id], clock.now < last.advanced(by: .seconds(10))
			{
				needed.insert(id)
			}
		}
		for id in desiredRelays.subtracting(needed) { withdrawRelay(id) }
		desiredRelays = needed
		relaySignal.yield()
		stateChanged.pulse()
	}

	func runRelays() async {
		await withTaskGroup(of: Int.self) { group in
			var workers: Set<Int> = []
			group.addTask {
				var iterator = self.relayChanges.makeAsyncIterator(); _ = await iterator.next(); return 0
			}
			while !stopped, !Task.isCancelled {
				for id in desiredRelays where !workers.contains(id) {
					workers.insert(id)
					group.addTask {
						await self.runRelay(id); return id
					}
				}
				guard let id = await group.next() else { break }
				if id == 0 {
					group.addTask {
						var iterator = self.relayChanges.makeAsyncIterator(); _ = await iterator.next(); return 0
					}
				} else {
					workers.remove(id)
				}
			}
			group.cancelAll()
		}
	}

	func runRelay(_ id: Int) async {
		let revision = relayRevisions[id, default: 0]
		var backoff = BrowserReconnectBackoff()
		while !stopped, !Task.isCancelled, desiredRelays.contains(id),
			revision == relayRevisions[id, default: 0]
		{
			guard let region = directory.snapshot.derpMap?.regions[id] else { break }
			var active: BrowserRelaySession?
			var connectedAt: BrowserClock.Instant?
			do {
				let relay: BrowserRelaySession
				if let existing = relays[id] {
					relay = existing
				} else {
					relay = try await Self.openRegion(
						region,
						key: identity.nodeKeys.clone(),
						preferred: id == homeRegion
					)
				}
				active = relay
				guard !stopped, !Task.isCancelled, desiredRelays.contains(id),
					revision == relayRevisions[id, default: 0]
				else {
					relay.stop()
					if relays[id] === relay { relays.removeValue(forKey: id) }
					break
				}
				relays[id] = relay
				connectedAt = clock.now
				stateChanged.pulse()
				try await withThrowingTaskGroup(of: Void.self) { group in
					group.addTask { try await relay.runWriter() }
					group.addTask { try await self.readRelay(relay, region: id, revision: revision) }
					do { _ = try await group.next() } catch {
						relay.stop(); group.cancelAll(); throw error
					}
					relay.stop()
					group.cancelAll()
				}
			} catch {
				// Failure withdraws this connection before retry. No saved frame
				// or application operation is replayed onto the replacement.
			}
			active?.stop()
			if let active, relays[id] === active { relays.removeValue(forKey: id) }
			stateChanged.pulse()
			guard !stopped, !Task.isCancelled, desiredRelays.contains(id),
				revision == relayRevisions[id, default: 0]
			else { break }
			let uptime = connectedAt.map { $0.duration(to: clock.now) } ?? .zero
			let delay = backoff.delay(afterUptime: uptime, jitter: .random(in: 0.8...1.2))
			// After five consecutive failures while online, prefer another home
			// region. Unlike the native policy, this region keeps retrying with
			// backoff for any peers that still use it.
			if backoff.consecutiveFailures == 5, BrowserCoreHost.isOnline {
				failOverHome(from: id)
			}
			do { try await waitToReconnect(after: delay) } catch { break }
		}
	}

	private func failOverHome(from id: Int) {
		exhaustedRelays.insert(id)
		guard id == homeRegion, let map = directory.snapshot.derpMap,
			let replacement = BrowserRelayPolicy.homeCandidates(map, preferred: configuration.preferredRelayRegion)
				.first(where: { !exhaustedRelays.contains($0) && $0 != id })
		else { return }
		homeRegion = replacement
		control?.stop()
		reconcileRelays()
	}

	func readRelay(
		_ relay: BrowserRelaySession,
		region: Int,
		revision: UInt64
	) async throws(any Error) {
		while !stopped, !Task.isCancelled {
			let packet = try await relay.receive()
			guard relays[region] === relay, desiredRelays.contains(region),
				relayRevisions[region, default: 0] == revision
			else { return }
			relayActivity[region] = clock.now
			let bytes = Array(packet.payloadBuffer.readableBytesView)
			try await deliver(engine.inbound(bytes, source: packet.source, unixTime: Self.unixTime))
			eventWake?.finish()
		}
	}
}
