// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import _InteropSupport
import ArgumentParser

@main
enum ControlRegistrationInterop {
	static func main() async throws(InteropFailure) {
		let arguments = RegistrationArguments.parseOrExit()
		try await InteropProbe.registration(
			hosted: arguments.hosted,
			controlURL: arguments.controlURL,
			trustRoots: arguments.trustRoots,
			credentialFile: arguments.credentialFile,
			hostname: arguments.hostname
		)
	}
}
