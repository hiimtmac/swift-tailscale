// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import PlatformFoundation

/// Names identify grants; declaring a name does not enable that capability.
package struct PeerCapability: Hashable, Sendable {
	package let name: String

	package init(_ name: String) {
		self.name = name
	}

	package static let fileSharingTarget = Self("https://tailscale.com/cap/file-sharing-target")
	package static let fileSharingSend = Self("https://tailscale.com/cap/file-send")
	package static let debugPeer = Self("https://tailscale.com/cap/debug-peer")
	package static let wakeOnLAN = Self("https://tailscale.com/cap/wake-on-lan")
	package static let ingress = Self("https://tailscale.com/cap/ingress")
	package static let webUI = Self("tailscale.com/cap/webui")
	package static let taildrive = Self("tailscale.com/cap/drive")
	package static let taildriveSharer = Self("tailscale.com/cap/drive-sharer")
	package static let kubernetes = Self("tailscale.com/cap/kubernetes")
	package static let relay = Self("tailscale.com/cap/relay")
	package static let relayTarget = Self("tailscale.com/cap/relay-target")
	package static let tsIDP = Self("tailscale.com/cap/tsidp")

	package var url: URL? {
		if let url = URL(string: name), url.scheme != nil { return url }
		guard !name.hasPrefix("https://") else { return nil }
		return URL(string: "https://" + name)
	}
	package var parts: (domain: String, capability: String)? {
		let text = name.hasPrefix("https://") ? name.dropFirst(8) : name[...]
		guard let slash = text.firstIndex(of: "/") else { return nil }
		return (String(text[..<slash]), String(text[text.index(after: slash)...]))
	}
}
