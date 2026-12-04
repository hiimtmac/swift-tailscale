// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
import Transport

struct PathDiscoveryStep: Sendable {
	var packets: [PathDiscoveryDatagram] = []
	var failures: [PeerID: DiscoExchangeError] = [:]
}
