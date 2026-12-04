// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
import Disco

import struct Disco.Endpoint

/// Small control-plane state owned by PeerRuntime. Packet/key ownership stays
/// in DiscoExchange; a round tag associates its authenticated results with us.
struct PeerPath<C: Clock<Duration>>: Sendable {
	var nextProbe: C.Instant
	var startedProbing = false
	var round: UInt64?
	var successes: [Endpoint: DiscoPong] = [:]
	var seen: [Endpoint: C.Instant] = [:]
	/// Endpoints already pinged in the current round.
	var probed: Set<Endpoint> = []
	/// Newly seen authenticated sources that the current round has not pinged.
	var unprobed: Set<Endpoint> = []
	/// Go-informed direct-path trust (D13): the latest successful Pong per endpoint.
	/// A selected path is trusted for `directPathTrust` after its own.
	var lastPong: [Endpoint: C.Instant] = [:]
	/// The selected, or most recently withdrawn, direct endpoint and its next heartbeat.
	var heartbeatEndpoint: Endpoint?
	var heartbeatAt: C.Instant?
}

extension PeerPath {
	enum SeenUpdate {
		case added
		case refreshed
		case refused
	}

	/// Records an authenticated UDP source (DX5). A full table first collects
	/// sources older than the seen lifetime; if it is still full, the new source is
	/// refused and existing candidates keep their place.
	mutating func noteSeen(
		_ endpoint: Endpoint,
		at now: C.Instant
	) -> SeenUpdate {
		if seen[endpoint] != nil {
			seen[endpoint] = now
			return .refreshed
		}
		if seen.count >= DiscoExchange<C>.candidateLimit { collectSeen(at: now) }
		guard seen.count < DiscoExchange<C>.candidateLimit else { return .refused }
		seen[endpoint] = now
		return .added
	}

	/// Forgets sources not seen within Rust's 30-second lifetime.
	mutating func collectSeen(at now: C.Instant) {
		seen = seen.filter { $0.value.duration(to: now) <= DiscoExchange<C>.candidateLifetime }
	}
}
