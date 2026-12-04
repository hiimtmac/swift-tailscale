// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import _InteropSupport
import ArgumentParser

@main
enum DERPInterop {
	static func main() async throws(InteropFailure) {
		let arguments = DERPArguments.parseOrExit()
		if arguments.mode != nil {
			try await InteropProbe.multiDERP(
				first: arguments.port,
				second: Int(arguments.rootsOrPort)!,
				roots: arguments.peerOrRoots
			)
			return
		}
		try await InteropProbe.derp(port: arguments.port, roots: arguments.rootsOrPort, peer: arguments.peerOrRoots)
	}
}
