// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control

/// Address selection uses only the authenticated network map, never host DNS.
public enum BrowserAddressFamily: Sendable {
	case automatic
	case ipv4
	case ipv6
}

/// Resource limits for a browser node. Buffers remain bounded independently of
/// total stream length. A full connection budget rejects new work promptly.
public struct BrowserConfiguration: Sendable {
	/// Tailscale's hosted control server.
	public static let hostedControlURL = "https://controlplane.tailscale.com"
	/// The ISRG roots that issue Tailscale-managed HTTPS certificates.
	public static let publicTrustRoots = BrowserPublicTrust.certificates

	public var hostname: String
	public var preferredRelayRegion: Int?
	public var maximumConnections: Int
	/// Bounds connection setup and the wait for each response head. Streaming
	/// bodies are bounded by the same duration without progress, not in total.
	public var requestTimeout: Duration
	public var maximumBufferedResponseBytes: Int
	/// An HTTPS control server base URL, optionally with a path prefix. It must serve
	/// `/key` with CORS for this origin and the `/ts2021` WebSocket upgrade. Plain
	/// HTTP is accepted only for a loopback host during development.
	public var controlURL: String
	/// PEM certificates trusted for HTTPS to tailnet peers.
	public var trustRoots: [String]
	/// Selects one of several saved identities for the same control server in this
	/// browser origin. Letters, digits, `.`, `_` and `-`, at most 64 characters.
	public var identityName: String
	/// Requests that the control server remove the node after inactivity.
	public var ephemeral: Bool

	public init(
		hostname: String = "wasm",
		preferredRelayRegion: Int? = nil,
		maximumConnections: Int = 16,
		requestTimeout: Duration = .seconds(30),
		maximumBufferedResponseBytes: Int = 65_536,
		controlURL: String = BrowserConfiguration.hostedControlURL,
		trustRoots: [String] = BrowserConfiguration.publicTrustRoots,
		identityName: String = "default",
		ephemeral: Bool = false
	) {
		self.hostname = hostname
		self.preferredRelayRegion = preferredRelayRegion
		self.maximumConnections = maximumConnections
		self.requestTimeout = requestTimeout
		self.maximumBufferedResponseBytes = maximumBufferedResponseBytes
		self.controlURL = controlURL
		self.trustRoots = trustRoots
		self.identityName = identityName
		self.ephemeral = ephemeral
	}

	var controlServer: BrowserControlServer? { BrowserControlServer(controlURL) }

	var registration: RegistrationConfiguration {
		RegistrationConfiguration(
			controlURL: controlURL,
			hostname: hostname,
			clientName: "browser",
			ephemeral: ephemeral
		)
	}

	/// localStorage key and Web Lock name share this identity scope.
	@_spi(BrowserSupport)
	public var identityScope: String {
		guard let server = controlServer else { return "" }
		return "\(server.authority)\(server.path):\(identityName)"
	}

	@_spi(BrowserSupport)
	public func validate() throws(BrowserClientError) {
		guard BrowserPeerDirectory.validHostname(hostname), (1...256).contains(maximumConnections),
			requestTimeout > .zero, requestTimeout <= .seconds(3600),
			(1...16_777_216).contains(maximumBufferedResponseBytes),
			preferredRelayRegion == nil || preferredRelayRegion! > 0,
			controlServer != nil,
			(1...64).contains(trustRoots.count),
			trustRoots.allSatisfy({ $0.utf8.count <= 16_384 && $0.contains("-----BEGIN CERTIFICATE-----") }),
			(1...64).contains(identityName.utf8.count),
			identityName.utf8.allSatisfy({
				(65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0)
					|| [45, 46, 95].contains($0)
			})
		else { throw .invalidConfiguration }
	}
}
