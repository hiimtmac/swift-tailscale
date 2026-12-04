// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Exact sanitized ts_netmon/tests/*.dat captures at b44db0da2dc2.
// Hex text avoids compiling large nested byte-array expressions.
import Testing

enum BSDDumpFixtures {
	struct Sample: Sendable, CustomTestStringConvertible {
		var testDescription: String { name }
		let name: String
		let count: Int
		let hex: String
		var bytes: [UInt8] {
			hex.split(whereSeparator: { $0.isWhitespace }).map { UInt8($0, radix: 16)! }
		}
	}
	static let samples: [Sample] = [
		// macos_if_san.dat: SHA-256 d147af22b57d6c33cb8821faf661000c092aea3793609cdf9a97aa121e8dd9e5
		Sample(
			name: "if",
			count: 41,
			hex: FixtureResource.text("BSDDumpFixtures/hex.0")
		),
		// macos_if2_san.dat: SHA-256 899934778cb86ba03a122f5a8fbd81692e56e3f06842e4a57f7d59d16a7e0dca
		Sample(
			name: "if2",
			count: 107,
			hex: FixtureResource.text("BSDDumpFixtures/hex.1")
		),
		// macos_rt_san.dat: SHA-256 9271278927c93c418973f2a964de80fd6e0c56e96fab4744de2a84439c3c3c28
		Sample(
			name: "rt",
			count: 115,
			hex: FixtureResource.text("BSDDumpFixtures/hex.2")
		),
		// macos_rt2_san.dat: SHA-256 742924984b74308153333ec38bfa49b7fee0bb47a3aacbd52c34d4f5c9692bcf
		Sample(
			name: "rt2",
			count: 115,
			hex: FixtureResource.text("BSDDumpFixtures/hex.3")
		),
	]
}
