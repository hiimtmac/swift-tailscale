// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import _InteropSupport
import ArgumentParser

@main
enum TailcatInterop {
	static func main() async throws(InteropFailure) {
		let arguments = TailcatArguments.parseOrExit()
		if arguments.mode == "serve" {
			try await InteropProbe.tailcatServe(
				derpPort: arguments.derpPort,
				stunPort: arguments.stunPort,
				trustRoots: arguments.trustRoots,
				derpOnly: arguments.derpOnly,
				addressFile: arguments.addressFile ?? "",
				reportFile: arguments.reportFile ?? ""
			)
		} else {
			try await InteropProbe.tailcatBulk(
				address: arguments.address ?? "",
				trustRoots: arguments.trustRoots,
				derpOnly: arguments.derpOnly,
				bytes: arguments.bytes,
				send: arguments.role == "send",
				holdFile: arguments.holdFile
			)
		}
	}
}
