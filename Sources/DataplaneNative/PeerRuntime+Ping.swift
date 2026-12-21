// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// tailscale-rs has no application ping.
import Control
package import enum Dataplane.DiscoAddress
package import Transport

import struct Disco.Endpoint

extension PeerRuntime {
	/// Go's Disco `tailscale ping`: one Ping through the peer's home DERP region,
	/// plus one to its selected direct path or, without one, to each advertised
	/// endpoint. The first Pong wins. Returns nil when nothing answers within
	/// `timeout`, or the peer has no Disco key or reachable route.
	package func ping(
		_ peer: PeerID,
		transport: UnderlayTransportID,
		timeout: Duration,
		send: @Sendable (PathDiscoveryDatagram) async -> Void
	) async throws(PeerRuntimeError) -> DiscoPingReply? where Address == DiscoAddress {
		guard !stopped else { throw .stopped }
		guard !Task.isCancelled else { throw .cancelled }
		let request = allocateWaiter()
		let (replies, continuation) = AsyncStream<DiscoPingReply>.makeStream(bufferingPolicy: .bufferingOldest(1))
		pings[request] = continuation
		defer {
			pings.removeValue(forKey: request)?.finish()
			disco?.endPing(request)
		}
		let datagrams = pingDatagrams(to: peer, request: request, transport: transport)
		guard !datagrams.isEmpty else { return nil }
		for datagram in datagrams {
			guard !Task.isCancelled else { throw .cancelled }
			await send(datagram)
		}
		let clock = self.clock
		let outcome = await withTaskGroup(of: Result<DiscoPingReply?, PeerRuntimeError>.self) { group in
			group.addTask {
				var iterator = replies.makeAsyncIterator()
				return await .success(iterator.next())
			}
			group.addTask {
				do {
					try await clock.sleep(for: timeout)
					return .success(nil)
				} catch is CancellationError {
					return .failure(.cancelled)
				} catch {
					return .failure(.clock(error))
				}
			}
			defer { group.cancelAll() }
			return await group.next() ?? .success(nil)
		}
		guard !Task.isCancelled else { throw .cancelled }
		// Shutdown ends the reply stream; that is not an unanswered ping.
		guard !stopped else { throw .stopped }
		return try outcome.get()
	}

	/// The path the peer's packets take now, as Go's `PeerStatus.CurAddr` and
	/// `Relay` report it: the selected direct UDP endpoint, or else its home DERP
	/// region once this node has a connection there. nil while it has neither.
	package func currentPath(_ peer: PeerID) -> DiscoPingPath? where Address == DiscoAddress {
		if let selected = selectedPaths[peer], case .udp(let endpoint) = selected.endpoint {
			return .direct(endpoint)
		}
		guard let entry = database.get(.id(peer)), let region = PeerNode(entry.node).derpRegion,
			derpTransports[region] != nil
		else { return nil }
		return .relay(region: region)
	}

	private func pingDatagrams(
		to peer: PeerID,
		request: UInt64,
		transport: UnderlayTransportID
	) -> [PathDiscoveryDatagram] where Address == DiscoAddress {
		guard let entry = database.get(.id(peer)) else { return [] }
		let node = PeerNode(entry.node)
		// Go's `discoPing` fails at once for an expired peer: nothing is sent.
		guard node.discoKey != nil, !node.node.expired else { return [] }
		var targets: [(DiscoPingPath, UnderlayDestination<DiscoAddress>)] = []
		if let region = node.derpRegion, let relay = derpTransports[region] {
			targets.append((.relay(region: region), .init(transport: relay, endpoint: .relay(node.node.key))))
		}
		if let selected = selectedPaths[peer], case .udp(let endpoint) = selected.endpoint {
			// As Go does for a trusted direct path: ping only it, so a reply from a
			// second candidate cannot make the reported path flap.
			targets.append((.direct(endpoint), selected))
		} else {
			var candidates = Set<Endpoint>()
			for control in node.node.endpoints {
				guard let endpoint = try? Endpoint(control: control), candidates.insert(endpoint).inserted
				else { continue }
				targets.append((.direct(endpoint), .init(transport: transport, endpoint: .udp(endpoint))))
			}
		}
		var datagrams: [PathDiscoveryDatagram] = []
		for (path, destination) in targets {
			guard let packet = try? disco?.ping(to: peer, request: request, path: path, database: database)
			else { continue }
			datagrams.append(PathDiscoveryDatagram(packet, to: destination))
		}
		return datagrams
	}
}
