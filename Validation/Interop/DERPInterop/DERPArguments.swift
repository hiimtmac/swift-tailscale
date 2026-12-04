// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ArgumentParser

/// Retains the existing harness layouts: port roots swift|go, or port port roots multi.
struct DERPArguments: ParsableCommand {
	static let configuration = CommandConfiguration(commandName: "DERPInterop")

	@Argument(help: "First loopback relay port.") var port: Int
	@Argument(help: "PEM trust roots, or the second relay port in multi mode.") var rootsOrPort: String
	@Argument(help: "Peer language (swift/go), or PEM trust roots in multi mode.") var peerOrRoots: String
	@Argument(help: "The literal 'multi' for the two-relay probe.") var mode: String?

	mutating func validate() throws(ValidationError) {
		guard (1...65535).contains(port) else { throw ValidationError("Port must be in 1...65535.") }
		if let mode {
			guard mode == "multi", let second = Int(rootsOrPort), (1...65535).contains(second) else {
				throw ValidationError("Multi mode requires port second-port trust-roots multi.")
			}
		} else {
			guard peerOrRoots == "swift" || peerOrRoots == "go" else {
				throw ValidationError("Peer language must be swift or go.")
			}
		}
	}
}
