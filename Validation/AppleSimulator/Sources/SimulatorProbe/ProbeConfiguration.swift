// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Foundation

/// Fixture values the host runner writes into the app's Documents directory.
/// The auth key belongs to a disposable Headscale fixture.
struct ProbeConfiguration: Decodable, Sendable {
	let controlURL: String
	let authKey: String
	/// Expected `/path` observation: `direct` or `relay`.
	let scenario: String
	let peerName: String
	let peerIPv4: String
	let peerIPv6: String
	/// A host loopback service that unmatched split-routing requests reach via OS networking.
	let osURL: String

	static let fileName = "probe-config.json"

	static func load(from directory: URL) throws(any Error) -> ProbeConfiguration {
		let data = try Data(contentsOf: directory.appending(path: fileName))
		return try JSONDecoder().decode(ProbeConfiguration.self, from: data)
	}
}
