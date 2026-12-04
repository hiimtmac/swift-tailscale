// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
import Disco
import Transport

import struct Disco.Endpoint

/// Authenticated packet origin, including unsolicited or late Disco traffic.
struct DiscoObservation: Sendable {
	let peer: PeerID
	let endpoint: Endpoint
}
