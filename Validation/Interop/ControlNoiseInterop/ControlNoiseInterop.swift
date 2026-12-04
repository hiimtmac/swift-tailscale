// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import _InteropSupport
import ArgumentParser

@main
enum ControlNoiseInterop {
	static func main() async throws(InteropFailure) {
		let arguments = NoiseArguments.parseOrExit()
		try await InteropProbe.controlNoise(port: arguments.port, serverKey: arguments.serverKey)
	}
}
