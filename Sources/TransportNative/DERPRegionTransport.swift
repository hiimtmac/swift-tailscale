// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_derp::dial at tailscale-rs v0.7.1 (a2a56c41). The caller owns setup deadlines and cancellation.
package import Control
package import ControlNative
import DERP
package import DERPNative
import NIOCore
package import NIOSSL

package enum DERPRegionTransport {
	/// Select TCP first, then verify TLS and upgrade HTTP on that same socket.
	/// TLS/HTTP failure ends this attempt; only TCP failure advances the server list.
	/// A failed upgrade exchange throws `ConnectionError.upgrade(_:)` (DERPNative).
	/// `proxies` (Tailcat only) reaches each node through a proxy as Go's
	/// derphttp does; `upgrade` selects the DERP or WebSocket request.
	package static func withConnection(
		region: DerpRegion,
		trustRoots: NIOSSLTrustRoots = .default,
		proxies: ProxyConfiguration? = nil,
		upgrade: DERPUpgrade = .derp,
		_ body: (HTTPTransport.Socket) async throws(ConnectionError) -> Void
	) async throws(ConnectionError) {
		guard !Task.isCancelled else { throw .cancelled }
		for server in region.nodes {
			guard !server.stunOnly, let identity = HTTPSProbe.certificateName(server) else { continue }
			let attempts = [LatencyConnectionAttempt(), LatencyConnectionAttempt()]
			defer { for attempt in attempts { attempt.cancel() } }
			do {
				let connected = try await withTaskCancellationHandler {
					let channel = await HTTPSProbe.race(
						server,
						ipv4: attempts[0],
						ipv6: attempts[1],
						proxies: proxies
					)
					guard let channel else { return false }
					try Task.checkCancellation()
					for attempt in attempts { attempt.closeExcept(channel) }
					let ipIdentity = HTTPSProbe.identityAddress(identity)
					guard HTTPSProbe.validName(server.hostname),
						HTTPSProbe.validName(identity) || ipIdentity != nil
					else { throw ConnectionError.invalidEndpoint }
					let context = try NIOSSLContext(
						configuration: HTTPSProbe.tlsConfiguration(
							trustRoots: trustRoots,
							verifyingHostname: ipIdentity == nil
						)
					)
					let handshake = try await channel.eventLoop.submit {
						guard channel.isActive else { throw ConnectionError.unexpectedEOF }
						// D15: a silent connection fails after Go's 120 s receive timeout.
						try DERPReadDeadline.install(on: channel)
						return try HTTPSProbe.installTLS(
							on: channel,
							context: context,
							serverName: ipIdentity == nil ? identity : nil,
							pin: HTTPSProbe.certificatePin(server)
						).completion
					}.getAbandoningOnCancel()
					try await handshake.getAbandoningOnCancel()
					if let ipIdentity {
						guard try await HTTPSProbe.peerCertificate(on: channel, matches: ipIdentity) else {
							throw ConnectionError.io("DERP certificate IP identity mismatch")
						}
					}
					let port = server.derpPort == 0 ? 443 : server.derpPort
					let authority = port == 443 ? server.hostname : "\(server.hostname):\(port)"
					let socket: HTTPTransport.Socket
					do {
						let upgraded = try await channel.eventLoop.submit {
							guard channel.isActive else { throw ConnectionError.unexpectedEOF }
							return try HTTPTransport.configureHTTP(on: channel, authority: authority, upgrade: upgrade)
						}.getAbandoningOnCancel()
						socket = try await upgraded.getAbandoningOnCancel()
					} catch {
						if Task.isCancelled { throw ConnectionError.cancelled }
						throw ConnectionError.upgrade((error as? ConnectionError) ?? .io(String(describing: error)))
					}
					try await body(socket)
					return true
				} onCancel: {
					for attempt in attempts { attempt.cancel() }
				}
				if Task.isCancelled { throw ConnectionError.cancelled }
				if connected { return }
			} catch {
				if Task.isCancelled { throw .cancelled }
				throw (error as? ConnectionError) ?? .io(String(describing: error))
			}
		}
		throw .io("No reachable DERP server")
	}
}
