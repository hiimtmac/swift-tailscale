// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
package import ControlNative
import PlatformFoundation

/// Registration options for an embedded node. Identity and authorization keys
/// are supplied separately. A node captures these options at construction;
/// only ``preferences`` can change afterwards, through
/// ``TailscaleNode/updatePreferences(_:)``.
public struct NodeConfiguration: Sendable, Equatable {
	public var controlURL: String
	/// The settings the node starts with and can change while it runs.
	public var preferences: NodePreferences
	/// The starting ``NodePreferences/hostname``.
	public var hostname: String? {
		get { preferences.hostname }
		set { preferences.hostname = newValue }
	}
	public var clientName: String?
	/// Tags to advertise, such as `tag:server` (Go's `--advertise-tags`). Control
	/// applies them only when the tailnet policy lets the node's owner or auth
	/// key use them.
	public var tags: [String]
	public var ephemeral: Bool
	/// The starting ``NodePreferences/acceptsSubnetRoutes``.
	public var acceptsSubnetRoutes: Bool {
		get { preferences.acceptsSubnetRoutes }
		set { preferences.acceptsSubnetRoutes = newValue }
	}
	/// Proxies for the node's control, DERP relay and relay-latency connections,
	/// as Go `tailscaled` and `tsnet` use them (`feature/useproxy`). By default
	/// these come from the process environment when the configuration is
	/// created. Direct UDP paths and STUN are never proxied, so a node that
	/// reaches the internet only through a proxy relays its traffic over DERP.
	public var proxies: Proxies
	/// Whether the node asks a home router to forward a public UDP port to it
	/// (NAT-PMP, PCP or UPnP), so peers can connect directly instead of through
	/// a relay. When false, the node never contacts the router.
	///
	/// On by default on macOS and Linux, as in Go, and off on iOS, tvOS, watchOS
	/// and visionOS, where contacting the router shows the system's local-network
	/// permission prompt. A true `TS_DISABLE_PORTMAPPER` in the process
	/// environment turns mapping off whatever this says.
	public var mapsPorts: Bool = {
		#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS)
			false
		#else
			true
		#endif
	}()

	/// Go's platform default for accepting subnet routes: on for iOS, tvOS,
	/// watchOS, visionOS, Android and Windows; off for macOS and Linux, as with
	/// `tsnet` and `tailscaled` there.
	public static var defaultAcceptsSubnetRoutes: Bool { PeerRoutePolicy.platformAcceptsSubnetRoutes }

	public init(
		controlURL: String = "https://controlplane.tailscale.com/",
		hostname: String? = nil,
		clientName: String? = nil,
		tags: [String] = [],
		ephemeral: Bool = false,
		acceptsSubnetRoutes: Bool = Self.defaultAcceptsSubnetRoutes,
		proxies: Proxies = .environment
	) {
		self.controlURL = controlURL
		preferences = NodePreferences(hostname: hostname, acceptsSubnetRoutes: acceptsSubnetRoutes)
		self.clientName = clientName
		self.tags = tags
		self.ephemeral = ephemeral
		self.proxies = proxies
	}

	/// Reads TS_CONTROL_URL, TS_HOSTNAME and the proxy variables described by
	/// ``Proxies``. An empty TS_CONTROL_URL keeps the
	/// default endpoint. Any other value that is not a valid URL is kept as given,
	/// so `TailscaleNode(configuration:)` throws `invalidConfiguration` instead of
	/// silently registering, with the auth key, at the public control plane. An
	/// explicitly empty hostname remains empty.
	public init(environment: [String: String]) {
		self.init(proxies: Proxies(environment: environment))
		if let text = environment["TS_CONTROL_URL"], !text.isEmpty {
			controlURL = ConfigurationURL.parse(text) ?? text
		}
		hostname = environment["TS_HOSTNAME"]
	}

	public static func fromEnvironment() -> Self {
		Self(environment: ProcessInfo.processInfo.environment)
	}

	public static func authKey() -> String? {
		authKey(environment: ProcessInfo.processInfo.environment)
	}

	/// `TS_AUTHKEY` when it is set and nonempty, otherwise `TS_AUTH_KEY`, in Go
	/// tsnet's order (difference AK1).
	public static func authKey(environment: [String: String]) -> String? {
		ControlNative::NodeConfiguration.authKey(environment: environment)
	}

	var registration: RegistrationConfiguration {
		RegistrationConfiguration(
			controlURL: controlURL,
			hostname: hostname,
			clientName: clientName,
			tags: tags,
			ephemeral: ephemeral
		)
	}
}

extension NodeConfiguration {
	/// Where the node finds outbound proxies, with Go's rules
	/// (`golang.org/x/net` `http/httpproxy` and `proxy`, as `tshttpproxy` and
	/// `netns` apply them):
	///
	/// - an HTTP proxy from `https_proxy`/`HTTPS_PROXY` for https URLs, or
	///   `http_proxy`/`HTTP_PROXY` for an http control URL, honoring
	///   `no_proxy`/`NO_PROXY`. An https proxy URL is reached over TLS, and
	///   `user:password@` becomes Basic `Proxy-Authorization`. `localhost` and
	///   loopback addresses never use an HTTP proxy.
	/// - otherwise a SOCKS5 proxy from `ALL_PROXY`/`all_proxy` (`socks5://` or
	///   `socks5h://`), honoring `NO_PROXY`.
	///
	/// Operating-system proxy settings and proxy auto-configuration are not read.
	public struct Proxies: Sendable, Equatable {
		let value: ProxyConfiguration

		private init(value: ProxyConfiguration) { self.value = value }

		/// Connect directly, ignoring the environment.
		public static let none = Proxies(value: ProxyConfiguration())

		/// The process environment's proxies, read when this is accessed.
		public static var environment: Proxies { Proxies(environment: ProcessInfo.processInfo.environment) }

		/// The proxies `environment`'s variables name, with the same rules as
		/// the process environment.
		public init(environment: [String: String]) {
			value = ProxyConfiguration(environment: environment)
		}

		/// Whether any proxy is configured.
		public var isEmpty: Bool { value.isEmpty }
	}

	/// The proxies to apply, or nil to connect directly.
	package var proxyConfiguration: ProxyConfiguration? { proxies.isEmpty ? nil : proxies.value }
}

extension TailscaleNode {
	/// The node's proxies for other outbound HTTPS, such as managed-certificate ACME requests.
	package var proxyConfiguration: ProxyConfiguration? { configuration.proxyConfiguration }
}

/// Descriptions name each proxy's scheme, host and port, never its credentials.
extension NodeConfiguration.Proxies: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
	public var description: String {
		guard !isEmpty else { return "Proxies(none)" }
		func text(_ proxy: ProxyURL) -> String {
			let host = proxy.host.contains(":") ? "[\(proxy.host)]" : proxy.host
			return "\(proxy.scheme)://\(host):\(proxy.effectivePort)"
		}
		var parts: [String] = []
		if let proxy = value.httpsProxy { parts.append("https: " + text(proxy)) }
		if let proxy = value.httpProxy { parts.append("http: " + text(proxy)) }
		if let proxy = value.allProxy { parts.append("all: " + text(proxy)) }
		return "Proxies(" + parts.joined(separator: ", ") + ")"
	}

	public var debugDescription: String { description }

	public var customMirror: Mirror { Mirror(self, children: [:]) }
}
