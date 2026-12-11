// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
import Keys
import NIOCore

/// Copyable NIO handles share one transport, but only the enclosing lifecycle
/// owns closure. No private keys remain here after the Noise handshake.
struct ControlNativeSession<C: Clock<Duration>>: ControlSessionTransport {
	let connection: ControlConnection.Connected
	let endpoint: ControlEndpoint
	let registration: RegisterRequest
	let clock: C
	let timeout: Duration
	let attempt: ControlConnectionAttempt
	let dialer: ControlDialer<C>

	func register(followup: String?) async throws(RegistrationError) -> RegisterResponse {
		var request = registration
		request.followup = followup
		return try await send(request, boundedBySetupDeadline: followup == nil)
	}

	/// Go's doLogin with Logout set: the current node key with an expiry far in
	/// the past (Unix time 123) and no auth key. Server error text rejects it.
	func logout() async throws(RegistrationError) {
		var request = registration
		request.auth = nil
		request.followup = nil
		request.expiry = .logoutExpiry
		try await ControlRegistration.validateLogout(response: send(request, boundedBySetupDeadline: true))
	}

	private func send(
		_ request: RegisterRequest,
		boundedBySetupDeadline bounded: Bool
	) async throws(RegistrationError) -> RegisterResponse {
		do {
			let body = try ByteBuffer(bytes: ControlJSON.encode(request))
			let post: @Sendable () async throws -> RegisterResponse = { [connection, endpoint, registration] in
				try await ControlHTTP2.post(
					multiplexer: connection.multiplexer,
					endpoint: endpoint,
					body: body,
					nodeKey: registration.nodeKey.description
				)
			}
			return try await withTaskCancellationHandler {
				// A followup long-polls until the user approves the device in a
				// browser. Rust and Go bound neither request; keep the setup deadline
				// for the initial register only, so slow approval is not a restart.
				guard bounded else { return try await post() }
				return try await ControlDeadline.run(
					clock: clock,
					deadline: clock.now.advanced(by: timeout),
					attempt: attempt,
					operation: post
				)
			} onCancel: {
				attempt.cancel()
			}
		} catch {
			throw .wrapping(error)
		}
	}

	func poll(
		request: MapRequest,
		onUpdate: @Sendable (MapResponse, NetmapSnapshot) async -> Bool
	) async throws(MapPollingError) {
		let watchdog = ControlMapWatchdog(clock: clock)
		do {
			try await withTaskCancellationHandler {
				try await watchdog.run(attempt: attempt) {
					try await ControlMapHTTP2.poll(
						multiplexer: connection.multiplexer,
						endpoint: endpoint,
						request: request,
						onUpdate: { response, snapshot in
							watchdog.pause()
							defer { watchdog.rearm() }
							if let plan = response.controlDialPlan { await dialer.update(plan) }
							return await onUpdate(response, snapshot)
						}
					)
				}
			} onCancel: {
				attempt.cancel()
			}
		} catch {
			throw .wrapping(error)
		}
	}

	/// The update runs on its own HTTP/2 stream of the shared connection. A
	/// cancelled caller ends only that stream; the deadline still closes the connection.
	func update(request: MapRequest) async throws(MapPollingError) {
		do {
			try await ControlDeadline.run(
				clock: clock,
				deadline: clock.now.advanced(by: timeout),
				attempt: attempt,
				closesOnCancellation: false
			) {
				try await ControlMapHTTP2.update(
					multiplexer: connection.multiplexer,
					endpoint: endpoint,
					request: request
				)
			}
		} catch {
			throw .wrapping(error)
		}
	}

	func close() async {
		attempt.cancel()
		await attempt.join(connection.channel)
	}
}
