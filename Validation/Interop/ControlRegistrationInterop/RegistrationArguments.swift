// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ArgumentParser

struct RegistrationArguments: ParsableCommand {
	static let configuration = CommandConfiguration(commandName: "ControlRegistrationInterop")

	@Flag(help: "Use the hosted probe: credential-file identity-file hostname.") var hosted = false
	@Argument(help: "Control URL; in hosted mode, the credential file.") var controlURL: String
	@Argument(help: "PEM trust roots; in hosted mode, the identity file.") var trustRoots: String
	@Argument(help: "Credential file; in hosted mode, the hostname.") var credentialFile: String
	@Argument(help: "Hostname for the local probe.") var hostname: String?

	mutating func validate() throws(ValidationError) {
		guard hosted ? hostname == nil : hostname != nil else {
			throw ValidationError(
				hosted
					? "Hosted mode requires credential-file identity-file hostname."
					: "Local mode requires control-url trust-roots credential-file hostname."
			)
		}
	}
}
