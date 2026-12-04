// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Generated from tailscale/wireguard-go v0.0.0-20261117232807-a1800e9c5305 device (hybrid IKhfs+psk2
// handshake, Go testing/cryptotest seed 1, fixed TAI64N clock). Hex records: name and bytes.
// Reproduce: scripts/references/fixtures.py write hybrid-handshake
enum HybridHandshakeVectors {
	static let records = FixtureResource.text("HybridHandshakeVectors/records")
}
