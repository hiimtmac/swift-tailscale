// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Copyable options for a scoped registration operation. NodeConfiguration owns
/// persistent identity and supplies the root configuration/environment defaults.
package struct RegistrationConfiguration: Sendable {
	package var controlURL: String
	package var hostname: String?
	package var clientName: String?
	package var tags: [String]
	package var ephemeral: Bool

	package init(
		controlURL: String = "https://controlplane.tailscale.com/",
		hostname: String? = nil,
		clientName: String? = nil,
		tags: [String] = [],
		ephemeral: Bool = false
	) {
		self.controlURL = controlURL
		self.hostname = hostname
		self.clientName = clientName
		self.tags = tags
		self.ephemeral = ephemeral
	}

	/// Go's Hostinfo.RequestTags: the tags control should apply, omitted when empty.
	/// Rust's registration ignores its configured tags (CR6).
	package var requestTags: [String]? { tags.isEmpty ? nil : tags }

	package var app: String { clientName.map { "swift-tailscale (\($0))" } ?? "swift-tailscale" }
}
