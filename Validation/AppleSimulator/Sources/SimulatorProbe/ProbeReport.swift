// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Foundation

/// One observed outcome. A check passes only when its expected outcome occurs.
struct ProbeCheck: Encodable, Sendable {
	let name: String
	let passed: Bool
	let detail: String
}

/// Results the host runner collects. `phase` advances as transitions complete.
struct ProbeReport: Encodable, Sendable {
	var phase = "starting"
	var checks: [ProbeCheck] = []
	var failure: String?

	static let fileName = "probe-result.json"

	var passed: Bool { failure == nil && !checks.isEmpty && checks.allSatisfy(\.passed) }

	func write(to directory: URL) throws(any Error) {
		let encoder = JSONEncoder()
		encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
		try encoder.encode(self).write(to: directory.appending(path: Self.fileName), options: .atomic)
	}
}
