// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import Control
@testable import ControlNative
import Testing

@Suite("Authenticated certificate DNS lifecycle", .timeLimit(.minutes(1)))
struct CertificateLifecycleTests {
	@Test("DNS publication uses only the active authorized session", arguments: [false, true])
	func publication(failure: Bool) async throws(any Error) {
		let clock = ControlManualClock()
		let session = CertificateTestSession(clock: clock, failure: failure)
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		await #expect(throws: CertificateControlError.unavailable) {
			try await lifecycle.setCertificateDNS(name: "node.ts.net", value: "proof")
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				await #expect(throws: ControlLifecycleError.cancelled) {
					try await lifecycle.run(
						clock: clock,
						connect: { () throws(RegistrationError) in session },
						onUpdate: { _ in true }
					)
				}
			}
			#expect(await clock.waitForSleepers(1))
			if failure {
				await #expect(throws: CertificateControlError.request(.httpStatus(403))) {
					try await lifecycle.setCertificateDNS(name: "node.ts.net", value: "proof")
				}
			} else {
				try await lifecycle.setCertificateDNS(name: "node.ts.net", value: "proof")
			}
			#expect(await session.publications == ["node.ts.net=proof"])
			group.cancelAll()
		}
		#expect(await session.closed)
		await #expect(throws: CertificateControlError.unavailable) {
			try await lifecycle.setCertificateDNS(name: "node.ts.net", value: "proof")
		}
	}
}

private actor CertificateTestSession: ControlSessionTransport {
	let clock: ControlManualClock
	let failure: Bool
	var publications: [String] = []
	var closed = false

	init(
		clock: ControlManualClock,
		failure: Bool
	) {
		self.clock = clock
		self.failure = failure
	}

	func register(followup: String?) -> RegisterResponse {
		var response = RegisterResponse()
		response.machineAuthorized = true
		return response
	}

	func poll(
		request: MapRequest,
		onUpdate: @Sendable (MapResponse, NetmapSnapshot) async -> Bool
	) async throws(MapPollingError) {
		do {
			try await clock.sleep(for: .seconds(3600))
		} catch {
			throw .cancelled
		}
	}

	func setCertificateDNS(
		name: String,
		value: String
	) throws(CertificateControlError) {
		publications.append(name + "=" + value)
		if failure { throw .request(.httpStatus(403)) }
	}

	func update(request: MapRequest) {}

	func close() {
		closed = true
	}
}

@Suite("Control certificate DNS deadline")
struct CertificateDNSDeadlineTests {
	@Test("set-dns outlasts the hosted control plane's observed publication delay")
	func deadline() {
		// The hosted service exceeded the 30 s session deadline; Go allows two minutes.
		#expect(CertificateDNSRequest.timeout == .seconds(120))
	}
}
