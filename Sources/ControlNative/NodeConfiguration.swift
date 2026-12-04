// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package import Keys
import PlatformFoundation

/// Package-scoped root configuration; the public product exposes its own options.
/// Persistent key ownership is separate from copyable registration options.
package struct NodeConfiguration: ~Copyable, Sendable {
	package let keyState: PersistState
	package var registration: RegistrationConfiguration

	package init(
		keyState: consuming PersistState = PersistState(),
		controlURL: String = "https://controlplane.tailscale.com/",
		hostname: String? = nil,
		clientName: String? = nil,
		tags: [String] = [],
		ephemeral: Bool = false
	) {
		self.keyState = keyState
		registration = RegistrationConfiguration(
			controlURL: controlURL,
			hostname: hostname,
			clientName: clientName,
			tags: tags,
			ephemeral: ephemeral
		)
	}

	/// Like Rust's default_with_key_file, this does not also read environment overrides.
	package init(keyFile path: String) async throws(KeyFileError) {
		try await self.init(keyState: KeyFile.load(at: path))
	}

	/// Environment capture is injectable so tests never mutate process-global state.
	/// Root Config preserves an absent hostname as nil when converting to control Config;
	/// the standalone Rust control Config's OS-hostname default is a different constructor.
	package init(environment: [String: String]) {
		self.init()
		// A malformed value is kept so registration fails instead of using the
		// public control plane; an empty value keeps the default.
		if let text = environment["TS_CONTROL_URL"], !text.isEmpty {
			registration.controlURL = ConfigurationURL.parse(text) ?? text
		}
		registration.hostname = environment["TS_HOSTNAME"]
	}

	/// Authorization credentials are deliberately not stored in configuration or key files.
	/// Go tsnet's order: a nonempty `TS_AUTHKEY`, otherwise `TS_AUTH_KEY` (Rust's
	/// only variable; difference AK1).
	package static func authKey(
		environment: [String: String] = ProcessInfo.processInfo.environment
	) -> String? {
		if let key = environment["TS_AUTHKEY"], !key.isEmpty { return key }
		return environment["TS_AUTH_KEY"]
	}

	package var debugDescription: String { "NodeConfiguration([redacted])" }
}
