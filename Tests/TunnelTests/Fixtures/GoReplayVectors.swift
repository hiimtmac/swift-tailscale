// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Generated from wireguard-go v0.0.0-20260904160635-24b5b6917431/replay/replay.go.
// Columns: counter, Go acceptance, original Rust acceptance (or -).
// Swift follows the Go receive policy over Rust (reference difference W2).
// Reproduce: scripts/references/fixtures.py write go-replay
enum GoReplayVectors {
	static let records = FixtureResource.text("GoReplayVectors/records")
}
