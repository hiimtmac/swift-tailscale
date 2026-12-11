// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ArgumentParser

struct NoiseArguments: ParsableCommand {
	static let configuration = CommandConfiguration(commandName: "ControlNoiseInterop")

	@Argument(help: "Loopback control server port.") var port: Int
	@Argument(help: "Control server machine public key.") var serverKey: String

	mutating func validate() throws(ValidationError) {
		guard (1...65535).contains(port) else { throw ValidationError("Port must be in 1...65535.") }
	}
}
