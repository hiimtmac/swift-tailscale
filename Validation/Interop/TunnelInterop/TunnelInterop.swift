// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import _InteropSupport
import ArgumentParser

@main
enum TunnelInterop {
	static func main() async throws(InteropFailure) {
		let arguments = TunnelArguments.parseOrExit()
		try await InteropProbe.tunnel(responder: arguments.responder)
	}
}
