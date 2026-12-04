// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package import Keys
package import NIOCore
package import NIOSSL

extension ControlRegistration {
	/// The caller supplies the resolved address and retains its machine identity.
	/// URL identity verification and scoped connection setup are shared with polling.
	package static func register<C: Clock<Duration>>(
		to address: SocketAddress,
		configuration: RegistrationConfiguration,
		machineKey: borrowing MachinePrivateKey,
		nodeKey: NodePublicKey,
		networkLockKey: NetworkLockPublicKey,
		authKey: String? = nil,
		followup: String? = nil,
		trustRoots: NIOSSLTrustRoots = .default,
		proxies: ProxyConfiguration? = nil,
		clock: C,
		timeout: Duration = .seconds(30),
		onCleanupError: (@Sendable (any Error) -> Void)? = nil
	) async throws(RegistrationError) -> RegisterResponse {
		guard !Task.isCancelled else { throw .cancelled }
		guard timeout > .zero else { throw .timedOut }
		let endpoint = try ControlEndpoint(configuration.controlURL)
		let deadline = clock.now.advanced(by: timeout)
		let attempt = ControlConnectionAttempt(onCleanupError: onCleanupError)
		do {
			return try await withTaskCancellationHandler {
				try Task.checkCancellation()
				let connection = try await ControlConnection.open(
					endpoint: endpoint,
					address: address,
					keyAddress: address,
					machineKey: machineKey,
					trustRoots: trustRoots,
					proxies: proxies,
					clock: clock,
					deadline: deadline,
					attempt: attempt
				)
				return try await attempt.withChannel(connection.channel) {
					let request = request(
						configuration: configuration,
						nodeKey: nodeKey,
						networkLockKey: networkLockKey,
						authKey: authKey,
						followup: followup
					)
					let body = try ByteBuffer(bytes: ControlJSON.encode(request))
					let response = try await ControlDeadline.run(
						clock: clock,
						deadline: deadline,
						attempt: attempt
					) {
						try await ControlHTTP2.post(
							multiplexer: connection.multiplexer,
							endpoint: endpoint,
							body: body,
							nodeKey: nodeKey.description
						)
					}
					// Awaiting administrator approval is success here, as in Go.
					_ = try validate(response: response)
					return response
				}
			} onCancel: {
				attempt.cancel()
			}
		} catch {
			attempt.cancel()
			// withChannel already classified the primary failure before cleanup.
			if let error = error as? RegistrationError { throw error }
			throw .wrapping(error)
		}
	}
}
