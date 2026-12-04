// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
/// One lifecycle scope owns the connection. Network waits must observe cancellation;
/// close also interrupts concurrent update requests. Native close-operation failures
/// reach the connection owner's cleanup reporter independently of the primary error;
/// close joins teardown and does not replace that initiating failure.
protocol ControlSessionTransport: Sendable {
	func register(followup: String?) async throws(RegistrationError) -> RegisterResponse

	func poll(
		request: MapRequest,
		onUpdate: @Sendable (MapResponse, NetmapSnapshot) async -> Bool
	) async throws(MapPollingError)

	func update(request: MapRequest) async throws(MapPollingError)

	/// Registers this session's node key with an expiry in the past.
	func logout() async throws(RegistrationError)

	func setCertificateDNS(
		name: String,
		value: String
	) async throws(CertificateControlError)

	func close() async
}

extension ControlSessionTransport {
	func logout() async throws(RegistrationError) {
		throw .transport
	}

	func setCertificateDNS(
		name: String,
		value: String
	) async throws(CertificateControlError) {
		throw .unavailable
	}
}
