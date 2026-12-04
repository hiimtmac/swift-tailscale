// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ArgumentParser

struct MapArguments: ParsableCommand {
	static let configuration = CommandConfiguration(commandName: "ControlMapInterop")

	@Argument(help: "Loopback control server URL.") var controlURL: String
	@Argument(help: "PEM trust roots file.") var trustRoots: String
	@Argument(help: "File containing the test authorization key.") var credentialFile: String
	@Argument(help: "Probe role: observer, peer, newpeer or update.") var role: String
	@Argument(help: "Directory for readiness and result files.") var directory: String

	mutating func validate() throws(ValidationError) {
		guard ["observer", "peer", "newpeer", "update"].contains(role) else {
			throw ValidationError("Role must be observer, peer, newpeer or update.")
		}
	}
}
