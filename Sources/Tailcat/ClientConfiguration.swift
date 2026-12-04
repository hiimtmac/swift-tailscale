// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// How a ``Client`` connects.
public struct ClientConfiguration: Sendable {
	/// The DERP map that resolves an address naming only a region ID, as the
	/// Go CLI's `tailcat serve` prints by default.
	public var derpMapURL: String
	package var options = RuntimeOptions()

	public init(derpMapURL: String = defaultDERPMapURL) {
		self.derpMapURL = derpMapURL
	}
}
