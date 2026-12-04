// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Rust b44db0da2dc2 / etherparse 0.19.0, ts_dataplane inbound inspection policy.
// Reproduce: scripts/references/fixtures.py write dataplane.
// Columns: bytes(hex), length, source(hex), destination(hex), protocol, destination port; '-' rejects.
enum DataplaneInspectionFixtures {
	static let text = FixtureResource.text("DataplaneInspectionFixtures/text")
}
