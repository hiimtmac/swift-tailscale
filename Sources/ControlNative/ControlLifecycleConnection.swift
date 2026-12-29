// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package import Keys
package import NIOCore
package import NIOSSL

extension ControlLifecycle {
	/// Own a connection from verified discovery through authorization and polling.
	/// Every reconnection performs a fresh handshake using the same borrowed identity.
	package func run<C: Clock<Duration>>(
		to address: SocketAddress? = nil,
		configuration: RegistrationConfiguration,
		machineKey: borrowing MachinePrivateKey,
		networkLockKey: NetworkLockPublicKey,
		authKey: String? = nil,
		oldNodeKey: NodePublicKey? = nil,
		nodeKeySignature: [UInt8]? = nil,
		trustRoots: NIOSSLTrustRoots = .default,
		proxies: ProxyConfiguration? = nil,
		clock: C,
		unixTime: (@Sendable () -> Duration)? = nil,
		timeout: Duration = .seconds(30),
		onCleanupError: (@Sendable (any Error) -> Void)? = nil,
		onAuthorization: @escaping @Sendable (AuthResponse) async -> Void = { _ in },
		c2n: C2NRouter = .standard,
		onUpdate: @escaping @Sendable (ControlLifecycleUpdate) async -> Bool
	) async throws(ControlLifecycleError) {
		let endpoint: ControlEndpoint
		do {
			guard timeout > .zero else { throw RegistrationError.timedOut }
			endpoint = try ControlEndpoint(configuration.controlURL)
		} catch {
			throw .registration(.wrapping(error))
		}
		var request = ControlRegistration.request(
			configuration: configuration,
			nodeKey: request.nodeKey,
			networkLockKey: networkLockKey,
			authKey: authKey,
			nodeKeySignature: nodeKeySignature
		)
		// Set after a node-key regeneration, so control links the new key to this node.
		request.oldNodeKey = oldNodeKey
		let registration = request
		let dialer = ControlDialer(clock: clock)
		let keyCache = ControlKeyCache()
		try await run(
			clock: clock,
			unixTime: unixTime,
			connect: { () async throws(RegistrationError) in
				let attempt = self.connectionAttempt(onCleanupError: onCleanupError)
				// A rename since the last attempt must survive reconnection.
				var updated = registration
				if let host = await self.registrationHostInfo { updated.hostinfo = host }
				let current = updated
				let candidate = await dialer.next()
				// Capture only the duration in the async setup closure, not the inline
				// UInt128-bearing candidate (Swift 6.4 capture probe; see
				// `ControlNative.docc/ReconnectLifecycle.md`).
				let dialTimeout = candidate?.timeout
				let target: SocketAddress?
				do {
					target =
						try candidate?.ip.map { try $0.socketAddress(port: endpoint.port) }
						?? address
				} catch {
					throw .invalidURL
				}
				do {
					return try await withTaskCancellationHandler {
						let connection = try await ControlConnection.open(
							endpoint: endpoint,
							address: target,
							keyAddress: address,
							machineKey: machineKey,
							trustRoots: trustRoots,
							proxies: proxies,
							clock: clock,
							deadline: clock.now.advanced(by: timeout),
							attempt: attempt,
							dialTimeout: dialTimeout,
							keyCache: keyCache
						)
						return ControlNativeSession(
							connection: connection,
							endpoint: endpoint,
							registration: current,
							clock: clock,
							timeout: timeout,
							attempt: attempt,
							dialer: dialer
						)
					} onCancel: {
						attempt.cancel()
					}
				} catch {
					attempt.cancel()
					throw .wrapping(error)
				}
			},
			onAuthorization: onAuthorization,
			c2n: c2n,
			onUpdate: onUpdate
		)
	}
}
