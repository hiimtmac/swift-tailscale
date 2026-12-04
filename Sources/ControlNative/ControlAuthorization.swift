// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control

/// One registration scope and its authorization queries. The caller owns the
/// runner task; cancelling a query only ends that query. Use a new instance for
/// a new lifecycle. Reconnection belongs to the enclosing control lifecycle.
/// See <doc:AuthorizationOutcomes>.
package actor ControlAuthorization {
	private enum Completion: Sendable {
		case response(AuthResponse)
		case failure(RegistrationError)

		func value() throws(RegistrationError) -> AuthResponse {
			switch self {
			case .response(let response): return response
			case .failure(let error): throw error
			}
		}
	}

	private var completion: Completion?
	private var started = false
	private var nextRequest: UInt64 = 0
	private var pending: [UInt64: AsyncStream<Completion>.Continuation] = [:]

	package init() {}

	var pendingRequestCount: Int { pending.count }

	/// Returns the current outcome, or suspends until the first outcome arrives.
	/// Each caller has its own single-element stream, preserving an interactive
	/// result even when successful followup finishes before the caller resumes.
	package func response() async throws(RegistrationError) -> AuthResponse {
		guard !Task.isCancelled else { throw .cancelled }
		if let completion { return try completion.value() }
		let id = nextRequest
		nextRequest += 1
		let (stream, continuation) = AsyncStream<Completion>.makeStream(
			bufferingPolicy: .bufferingOldest(1)
		)
		pending[id] = continuation
		defer { pending.removeValue(forKey: id)?.finish() }
		var iterator = stream.makeAsyncIterator()
		guard let result = await iterator.next(), !Task.isCancelled else { throw .cancelled }
		return try result.value()
	}

	/// Drives the selected reference's interactive followup loop. The operation
	/// supplies the scoped network registration and its injected clock/deadline.
	/// A rejected key is terminal: publish keyRejected and rethrow the typed error.
	package func run(
		_ register: @Sendable (String?) async throws(RegistrationError) -> RegisterResponse,
		onResponse: @Sendable (AuthResponse) async -> Void = { _ in }
	) async throws(RegistrationError) -> RegisterResponse {
		guard !started else { throw .authorizationAlreadyStarted }
		started = true
		var followup: String?
		do {
			while true {
				guard !Task.isCancelled else { throw RegistrationError.cancelled }
				do {
					let response = try await register(followup)
					guard !Task.isCancelled else { throw RegistrationError.cancelled }
					let outcome: AuthResponse =
						try ControlRegistration.validate(response: response) ? .authorized : .machineApprovalRequired
					update(.response(outcome))
					await onResponse(outcome)
					return response
				} catch RegistrationError.machineNotAuthorized(authURL: .some(let url)) {
					guard !Task.isCancelled else { throw RegistrationError.cancelled }
					followup = url
					update(.response(.interactiveAuthRequired(url)))
					await onResponse(.interactiveAuthRequired(url))
				}
			}
		} catch {
			let error = RegistrationError.wrapping(error)
			if error == .machineNotAuthorized(authURL: nil) {
				update(.response(.keyRejected))
				await onResponse(.keyRejected)
			} else {
				update(.failure(error))
			}
			throw error
		}
	}

	private func update(_ value: Completion) {
		completion = value
		let requests = pending
		pending.removeAll(keepingCapacity: true)
		for continuation in requests.values {
			continuation.yield(value)
			continuation.finish()
		}
	}
}
