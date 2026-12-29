// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys
import PlatformFoundation

package enum ControlRegistration {
	package static func request(
		configuration: RegistrationConfiguration,
		nodeKey: NodePublicKey,
		networkLockKey: NetworkLockPublicKey,
		authKey: String? = nil,
		nodeKeySignature: [UInt8]? = nil,
		followup: String? = nil
	) -> RegisterRequest {
		var request = RegisterRequest()
		request.nodeKey = nodeKey
		request.nlKey = networkLockKey
		request.auth = authKey.map { RegisterAuth(authKey: $0) }
		request.nodeKeySignature = nodeKeySignature.map { JSONBytes($0) }
		request.followup = followup
		request.hostinfo.hostname = configuration.hostname ?? ""
		request.hostinfo.app = configuration.app
		request.hostinfo.ipnVersion = "0.1.0"
		request.hostinfo.requestTags = configuration.requestTags
		request.ephemeral = configuration.ephemeral
		return request
	}

	/// Classifies a registration response in Go's order (`direct.go` `doLogin`):
	/// server error text rejects the registration, an expired node key or a returned
	/// Tailnet Lock signature needs a new key, an auth URL needs interactive login, and otherwise registration
	/// succeeded. Returns whether the machine is already approved; Go does not
	/// treat `MachineAuthorized: false` without a URL as failure, but waits for an
	/// administrator to approve the device while the map poll runs. Rust rejects
	/// that case; reference difference CR4, described in the ControlNative AuthorizationOutcomes article.
	package static func validate(response: RegisterResponse) throws(RegistrationError) -> Bool {
		guard response.error.isEmpty else { throw .machineNotAuthorized(authURL: nil) }
		if let signature = response.nodeKeySignature?.bytes, !signature.isEmpty {
			throw .nodeKeyExpired(signature: signature)
		}
		guard !response.nodeKeyExpired else { throw .nodeKeyExpired(signature: nil) }
		if !response.authUrl.isEmpty {
			guard let url = URL(string: response.authUrl, encodingInvalidCharacters: false),
				url.scheme != nil
			else {
				throw .invalidResponse
			}
			throw .machineNotAuthorized(authURL: response.authUrl)
		}
		return response.machineAuthorized
	}

	/// A logout succeeds unless control returns error text, which Go reports to
	/// the user as is.
	package static func validateLogout(response: RegisterResponse) throws(RegistrationError) {
		guard response.error.isEmpty else { throw .rejected(response.error) }
	}
}
