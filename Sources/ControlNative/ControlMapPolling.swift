// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package import Keys
package import NIOCore
package import NIOSSL

package enum ControlMapPolling {
	/// Swift-native replacement for the reference's map request builder.
	package static func request(
		configuration: RegistrationConfiguration,
		nodeKey: NodePublicKey,
		discoKey: DiscoPublicKey,
		stream: Bool = true,
		endpoints: [Endpoint] = [],
		preferredDERP: Int = 0,
		derpLatencies: [String: Double]? = nil
	) -> MapRequest {
		var request = MapRequest()
		request.nodeKey = nodeKey
		request.discoKey = discoKey
		request.stream = stream
		request.keepAlive = stream
		request.omitPeers = !stream
		request.endpoints = endpoints
		var host = HostInfo()
		host.hostname = configuration.hostname ?? ""
		host.app = configuration.app
		host.ipnVersion = "0.1.0"
		host.requestTags = configuration.requestTags
		request.hostInfo = host
		if preferredDERP != 0 || derpLatencies != nil {
			request.setDERP(preferred: preferredDERP, latencies: derpLatencies)
		}
		return request
	}

	/// Poll an already registered identity. Each fully decoded response reaches the
	/// consumer with coherent state, in wire order. Awaiting the consumer supplies
	/// backpressure; returning false closes the stream. No reconnect is implicit.
	/// The timeout bounds setup, not the lifetime of the long-lived map stream.
	package static func poll<C: Clock<Duration>>(
		to address: SocketAddress,
		configuration: RegistrationConfiguration,
		machineKey: borrowing MachinePrivateKey,
		request: MapRequest,
		trustRoots: NIOSSLTrustRoots = .default,
		proxies: ProxyConfiguration? = nil,
		clock: C,
		timeout: Duration = .seconds(30),
		onCleanupError: (@Sendable (any Error) -> Void)? = nil,
		onUpdate: @escaping @Sendable (MapResponse, NetmapSnapshot) async -> Bool
	) async throws(MapPollingError) {
		guard !Task.isCancelled else { throw .cancelled }
		guard request.stream, !request.omitPeers, request.compress.isEmpty else {
			throw .invalidResponse
		}
		let attempt = ControlConnectionAttempt(onCleanupError: onCleanupError)
		// withChannel adapts failures to RegistrationError, which cannot represent
		// map stream failures. Keep the stream's typed failure, classified before
		// cleanup awaits, so it reaches the caller unchanged.
		var streamFailure: MapPollingError?
		do {
			guard timeout > .zero else { throw RegistrationError.timedOut }
			let endpoint = try ControlEndpoint(configuration.controlURL)
			try await withTaskCancellationHandler {
				let connection = try await ControlConnection.open(
					endpoint: endpoint,
					address: address,
					keyAddress: address,
					machineKey: machineKey,
					trustRoots: trustRoots,
					proxies: proxies,
					clock: clock,
					deadline: clock.now.advanced(by: timeout),
					attempt: attempt
				)
				try await attempt.withChannel(connection.channel) {
					do {
						try await ControlMapHTTP2.poll(
							multiplexer: connection.multiplexer,
							endpoint: endpoint,
							request: request,
							onUpdate: onUpdate
						)
					} catch {
						streamFailure = .wrapping(error)
						throw error
					}
					try Task.checkCancellation()
				}
			} onCancel: {
				attempt.cancel()
			}
		} catch {
			attempt.cancel()
			if let streamFailure { throw streamFailure }
			// Preserve the failure classified before awaited cleanup, including when
			// cancellation arrives during closure rather than during the operation.
			if let error = error as? RegistrationError {
				throw error == .cancelled ? .cancelled : .connection(error)
			}
			throw .wrapping(error)
		}
	}

	/// Publish endpoint/Hostinfo changes without replacing the active map stream.
	package static func update<C: Clock<Duration>>(
		to address: SocketAddress,
		configuration: RegistrationConfiguration,
		machineKey: borrowing MachinePrivateKey,
		request: MapRequest,
		trustRoots: NIOSSLTrustRoots = .default,
		proxies: ProxyConfiguration? = nil,
		clock: C,
		timeout: Duration = .seconds(30),
		onCleanupError: (@Sendable (any Error) -> Void)? = nil
	) async throws(MapPollingError) {
		guard !Task.isCancelled else { throw .cancelled }
		guard !request.stream, request.omitPeers, request.compress.isEmpty else {
			throw .invalidResponse
		}
		let attempt = ControlConnectionAttempt(onCleanupError: onCleanupError)
		do {
			guard timeout > .zero else { throw RegistrationError.timedOut }
			let endpoint = try ControlEndpoint(configuration.controlURL)
			let deadline = clock.now.advanced(by: timeout)
			try await withTaskCancellationHandler {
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
				try await attempt.withChannel(connection.channel) {
					try await ControlDeadline.run(clock: clock, deadline: deadline, attempt: attempt) {
						try await ControlMapHTTP2.update(
							multiplexer: connection.multiplexer,
							endpoint: endpoint,
							request: request
						)
					}
				}
			} onCancel: {
				attempt.cancel()
			}
		} catch {
			attempt.cancel()
			// Preserve the failure classified before awaited cleanup, including when
			// cancellation arrives during closure rather than during the operation.
			if let error = error as? RegistrationError {
				throw error == .cancelled ? .cancelled : .connection(error)
			}
			throw .wrapping(error)
		}
	}
}
