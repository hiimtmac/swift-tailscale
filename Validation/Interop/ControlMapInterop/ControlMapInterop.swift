// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import _InteropSupport
import ArgumentParser

@main
enum ControlMapInterop {
	static func main() async throws(InteropFailure) {
		let arguments = MapArguments.parseOrExit()
		try await InteropProbe.controlMap(
			controlURL: arguments.controlURL,
			trustRoots: arguments.trustRoots,
			credentialFile: arguments.credentialFile,
			role: arguments.role,
			directory: arguments.directory
		)
	}
}
