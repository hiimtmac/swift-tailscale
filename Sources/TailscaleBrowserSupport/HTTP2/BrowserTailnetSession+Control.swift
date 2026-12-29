// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Keys
import Netstack

extension BrowserTailnetSession {
	func runControl() async throws(any Error) {
		var backoff = BrowserReconnectBackoff()
		while !stopped, !Task.isCancelled {
			var connectedAt: BrowserClock.Instant?
			do {
				if control == nil {
					let identity = identity.clone()
					control = try await BrowserControlSession.enroll(
						identity: identity,
						endpoint: controlEndpoint,
						authKey: "",
						registration: configuration.registration,
						homeRegion: homeRegion,
						lock: lock
					)
					let map = try await control!.nextSnapshot()
					try await apply(map, replacement: true)
				}
				let current = control!
				controlReady = true
				connectedAt = clock.now
				stateChanged.pulse()
				try await withThrowingTaskGroup(of: Void.self) { group in
					group.addTask { try await current.drive() }
					group.addTask {
						while !Task.isCancelled {
							let map = try await current.nextSnapshot()
							try await self.apply(map)
						}
					}
					do { _ = try await group.next() } catch {
						current.stop(); group.cancelAll(); throw error
					}
					current.stop()
					group.cancelAll()
				}
			} catch let error as BrowserClientError
				where error == .closed || error == .authenticationRejected || error.isLoginRequired
			{
				// A changed local identity, or a node the server no longer
				// authorizes, ends the node's scope; reconnecting cannot repair it.
				throw error
			} catch {
				// A map too large for the browser buffer comes back on every
				// reconnect; report it rather than retry forever.
				if control?.exceededMapLimit == true {
					control?.stop()
					throw BrowserClientError.responseTooLarge
				}
				// Re-enroll the saved identity without retaining an enrollment key.
				// Existing valid peer streams survive a control transport outage.
			}
			control?.stop()
			control = nil
			controlReady = false
			stateChanged.pulse()
			guard !stopped, !Task.isCancelled else { return }
			let uptime = connectedAt.map { $0.duration(to: clock.now) } ?? .zero
			do {
				try await waitToReconnect(
					after: backoff.delay(afterUptime: uptime, jitter: .random(in: 0.8...1.2))
				)
			} catch { return }
		}
	}

	/// Waits out a reconnect delay. While the browser reports itself offline it
	/// waits for the `online` event (rechecking at the maximum delay); a network
	/// change also ends the delay early.
	func waitToReconnect(after delay: Duration) async throws(any Error) {
		var remaining = delay
		repeat {
			guard !stopped else { throw BrowserClientError.closed }
			try Task.checkCancellation()
			let offline = !BrowserCoreHost.isOnline
			let wait = offline ? BrowserReconnectBackoff.maximumDelay : remaining
			if wait <= .zero, !offline { return }
			let changed = try await withThrowingTaskGroup(of: Bool.self) { group in
				group.addTask {
					await BrowserCoreHost.provider.waitForNetworkChange(); return true
				}
				group.addTask {
					try await self.clock.sleep(for: wait); return false
				}
				defer { group.cancelAll() }
				return try await group.next() ?? false
			}
			if changed || !offline { return }
			remaining = .zero
		} while true
	}

	func apply(
		_ snapshot: NetmapSnapshot,
		replacement: Bool = false
	) async throws(any Error) {
		guard let local = snapshot.node, local.key == identity.nodeKeys.publicKey,
			!local.expired, !local.addresses.isEmpty
		else { throw BrowserClientError.closed }
		let old = directory.snapshot.derpMap?.regions ?? [:]
		let new = snapshot.derpMap?.regions ?? [:]
		for id in Set(old.keys).union(new.keys) {
			let previous = old[id].map(BrowserRelayPolicy.urls)
			let current = new[id].map(BrowserRelayPolicy.urls)
			if previous != current || (replacement && exhaustedRelays.contains(id)) {
				relayRevisions[id, default: 0] += 1
				relays[id]?.stop()
				exhaustedRelays.remove(id)
			}
		}
		directory = BrowserPeerDirectory(snapshot: snapshot)
		engine.apply(snapshot)
		for (id, stream) in streams where !directory.contains(stream.destination) {
			await stream.close()
			streams.removeValue(forKey: id)
		}
		try await stack.setAddresses(local.addresses.map(\.ip.address))
		if new[homeRegion] == nil || new[homeRegion]!.noMeasureNoHome {
			guard let map = snapshot.derpMap,
				let home = BrowserRelayPolicy.homeCandidates(map, preferred: configuration.preferredRelayRegion)
					.first
			else { throw BrowserClientError.closed }
			homeRegion = home
			control?.stop()
		}
		reconcileRelays()
		eventWake?.finish()
	}
}
