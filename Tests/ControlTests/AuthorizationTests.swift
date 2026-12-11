// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
// Behavioral cases from ts_runtime::control_runner at b44db0da; no upstream unit tests exist.
import Testing

@testable import Control

@Suite("Control authorization outcomes", .timeLimit(.minutes(1)))
struct AuthorizationTests {
	private let url = "https://example.com/auth"

	@Test("Pending and later callers receive authorized or rejected state", arguments: [false, true])
	func terminal(authorized: Bool) async throws {
		let authorization = ControlAuthorization()
		let expected: AuthResponse = authorized ? .authorized : .keyRejected
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			for _ in 0..<3 {
				group.addTask { () async throws in
					#expect(try await authorization.response() == expected)
				}
			}
			try await waitForRequests(3, on: authorization)
			do {
				let response = try await authorization.run { followup throws(RegistrationError) in
					#expect(followup == nil)
					var response = RegisterResponse()
					response.machineAuthorized = authorized
					// Headscale rejects an invalid key with error text and no URL.
					if !authorized { response.error = "invalid auth key" }
					return response
				}
				#expect(response.machineAuthorized && authorized)
			} catch {
				#expect(!authorized)
				#expect(error as? RegistrationError == .machineNotAuthorized(authURL: nil))
			}
			try await group.waitForAll()
		}
		#expect(try await authorization.response() == expected)
		#expect(await authorization.pendingRequestCount == 0)
	}

	@Test(
		"Interactive callers resolve before followup, then later callers see the final state",
		arguments: [false, true]
	)
	func interactive(authorized: Bool) async throws {
		let authorization = ControlAuthorization()
		let clock = ControlManualClock()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			for _ in 0..<3 {
				group.addTask { () async throws in
					#expect(try await authorization.response() == .interactiveAuthRequired(url))
				}
			}
			try await waitForRequests(3, on: authorization)
			group.addTask { () async throws in
				do {
					_ = try await authorization.run { followup async throws(RegistrationError) in
						var response = RegisterResponse()
						if let followup {
							#expect(followup == url)
							do { try await clock.sleep(for: .seconds(1)) } catch {
								throw .cancelled
							}
							response.machineAuthorized = authorized
							if !authorized { response.error = "invalid auth key" }
						} else {
							response.authUrl = url
						}
						return response
					}
					#expect(authorized)
				} catch {
					#expect(!authorized)
					#expect(error as? RegistrationError == .machineNotAuthorized(authURL: nil))
				}
			}
			#expect(await clock.waitForSleepers(1))
			#expect(try await authorization.response() == .interactiveAuthRequired(url))
			#expect(await authorization.pendingRequestCount == 0)
			await clock.advance(by: .seconds(1))
			try await group.waitForAll()
		}
		#expect(try await authorization.response() == (authorized ? .authorized : .keyRejected))
	}

	@Test("A followup answered with a fresh URL publishes it and follows it up, as Go's auto client does")
	func replacedURL() async throws {
		let authorization = ControlAuthorization()
		let outcomes = LifecycleTestConsumer()
		let fresh = "https://example.com/a/fresh"
		let response = try await authorization.run(
			{ followup throws(RegistrationError) in
				var response = RegisterResponse()
				switch followup {
				case nil: response.authUrl = url
				case url: response.authUrl = fresh
				default:
					#expect(followup == fresh)
					response.machineAuthorized = true
				}
				return response
			},
			onResponse: { await outcomes.authorized($0) }
		)
		#expect(response.machineAuthorized)
		#expect(
			await outcomes.authorization == [
				.interactiveAuthRequired(url), .interactiveAuthRequired(fresh), .authorized,
			]
		)
	}

	@Test("Registration without approval or a URL succeeds and waits for an administrator, as in Go")
	func approvalRequired() async throws {
		let authorization = ControlAuthorization()
		let outcomes = LifecycleTestConsumer()
		let response = try await authorization.run(
			{ _ throws(RegistrationError) in RegisterResponse() },
			onResponse: { await outcomes.authorized($0) }
		)
		#expect(!response.machineAuthorized)
		#expect(try await authorization.response() == .machineApprovalRequired)
		#expect(await outcomes.authorization == [.machineApprovalRequired])
	}

	@Test(
		"Transport and malformed URL failures resolve every caller",
		arguments: [RegistrationError.transport, .invalidResponse, .timedOut]
	)
	func failure(error: RegistrationError) async throws {
		let authorization = ControlAuthorization()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			for _ in 0..<3 {
				group.addTask { () async throws in
					await #expect(throws: error) { try await authorization.response() }
				}
			}
			try await waitForRequests(3, on: authorization)
			await #expect(throws: error) {
				try await authorization.run { _ throws(RegistrationError) in
					if error == .invalidResponse {
						var response = RegisterResponse()
						response.authUrl = "not a URL"
						return response
					}
					throw error
				}
			}
			try await group.waitForAll()
		}
		await #expect(throws: error) { try await authorization.response() }
		#expect(await authorization.pendingRequestCount == 0)
	}

	@Test("Cancelling a pending caller removes it without cancelling registration")
	func cancelledCaller() async throws {
		let authorization = ControlAuthorization()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { () async throws in
				await #expect(throws: RegistrationError.cancelled) { try await authorization.response() }
			}
			try await waitForRequests(1, on: authorization)
			group.cancelAll()
		}
		#expect(await authorization.pendingRequestCount == 0)
		_ = try await authorization.run { _ throws(RegistrationError) in
			var response = RegisterResponse()
			response.machineAuthorized = true
			return response
		}
		#expect(try await authorization.response() == .authorized)
	}

	@Test(
		"Cancelling the registration scope resolves callers and cancels followup",
		arguments: [false, true]
	)
	func cancelledRunner(interactive: Bool) async throws {
		let authorization = ControlAuthorization()
		let clock = ControlManualClock()
		try await withThrowingTaskGroup(of: Void.self) { waiters in
			defer { waiters.cancelAll() }
			waiters.addTask { () async throws in
				if interactive {
					#expect(try await authorization.response() == .interactiveAuthRequired(url))
				} else {
					await #expect(throws: RegistrationError.cancelled) { try await authorization.response() }
				}
			}
			try await waitForRequests(1, on: authorization)
			await withTaskGroup(of: Void.self) { runner in
				runner.addTask {
					await #expect(throws: RegistrationError.cancelled) {
						try await authorization.run { followup async throws(RegistrationError) in
							if interactive, followup == nil {
								var response = RegisterResponse()
								response.authUrl = url
								return response
							}
							do { try await clock.sleep(for: .seconds(1)) } catch {
								throw .cancelled
							}
							return RegisterResponse()
						}
					}
				}
				#expect(await clock.waitForSleepers(1))
				runner.cancelAll()
			}
			try await waiters.waitForAll()
		}
		await #expect(throws: RegistrationError.cancelled) { try await authorization.response() }
		#expect(await authorization.pendingRequestCount == 0)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("An authorization instance has exactly one registration runner")
	func duplicateRunner() async throws {
		let authorization = ControlAuthorization()
		_ = try await authorization.run { _ throws(RegistrationError) in
			var response = RegisterResponse()
			response.machineAuthorized = true
			return response
		}
		await #expect(throws: RegistrationError.authorizationAlreadyStarted) {
			try await authorization.run { _ throws(RegistrationError) in
				Issue.record("A duplicate runner must not issue a request")
				return RegisterResponse()
			}
		}
		#expect(try await authorization.response() == .authorized)
	}

	@Test("Immediate followup preserves the first interactive response for pending callers")
	func immediateFollowup() async throws {
		let authorization = ControlAuthorization()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			for _ in 0..<3 {
				group.addTask { () async throws in
					#expect(try await authorization.response() == .interactiveAuthRequired(url))
				}
			}
			try await waitForRequests(3, on: authorization)
			_ = try await authorization.run { followup throws(RegistrationError) in
				var response = RegisterResponse()
				response.machineAuthorized = followup != nil
				response.authUrl = followup == nil ? url : ""
				return response
			}
			try await group.waitForAll()
		}
		#expect(try await authorization.response() == .authorized)
	}

	@Test("A second runner cannot replace an in-progress authorization")
	func concurrentRunner() async throws {
		let authorization = ControlAuthorization()
		let clock = ControlManualClock()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				_ = try await authorization.run { _ async throws(RegistrationError) in
					do { try await clock.sleep(for: .seconds(1)) } catch {
						throw .cancelled
					}
					var response = RegisterResponse()
					response.machineAuthorized = true
					return response
				}
			}
			#expect(await clock.waitForSleepers(1))
			await #expect(throws: RegistrationError.authorizationAlreadyStarted) {
				try await authorization.run { _ throws(RegistrationError) in
					Issue.record("Concurrent runner issued a request")
					return RegisterResponse()
				}
			}
			await clock.advance(by: .seconds(1))
			try await group.waitForAll()
		}
		#expect(try await authorization.response() == .authorized)
	}

	@Test("Already-cancelled runner resolves waiters without issuing a request")
	func alreadyCancelled() async {
		let authorization = ControlAuthorization()
		await withTaskGroup(of: Void.self) { group in
			group.cancelAll()
			group.addTask {
				await #expect(throws: RegistrationError.cancelled) {
					try await authorization.run { _ throws(RegistrationError) in
						Issue.record("Cancelled runner issued a request")
						return RegisterResponse()
					}
				}
				await #expect(throws: RegistrationError.cancelled) { try await authorization.response() }
			}
		}
		await #expect(throws: RegistrationError.cancelled) { try await authorization.response() }
		#expect(await authorization.pendingRequestCount == 0)
	}

	private func waitForRequests(
		_ count: Int,
		on authorization: ControlAuthorization
	) async throws {
		// Observe actual actor state, rather than guessing how many executor yields settle tasks.
		while await authorization.pendingRequestCount != count {
			try Task.checkCancellation()
			await Task.yield()
		}
	}
}
