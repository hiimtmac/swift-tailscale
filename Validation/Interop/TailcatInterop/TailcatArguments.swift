// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ArgumentParser

struct TailcatArguments: ParsableCommand {
	static let configuration = CommandConfiguration(
		commandName: "TailcatInterop",
		abstract: "Release-build Tailcat transfers for scripts/benchmarks/benchmark-tailcat.py."
	)

	@Argument(help: "serve or bulk.") var mode: String
	@Option(help: "The local DERP port (serve).") var derpPort: Int = 0
	@Option(help: "The local STUN port (serve).") var stunPort: Int = -1
	@Option(help: "PEM roots for DERP TLS.") var trustRoots: String
	@Flag(help: "Keep every packet on DERP.") var derpOnly = false
	@Option(help: "Where the server writes its address (serve).") var addressFile: String?
	@Option(help: "Where the server writes each transfer's usage (serve).") var reportFile: String?
	@Option(help: "The server address (bulk).") var address: String?
	@Option(help: "Bytes to transfer (bulk).") var bytes: Int = 64 << 20
	@Option(help: "send or receive, from the client (bulk).") var role: String = "send"
	@Option(help: "Created when ready; the transfer waits for this path plus .go (bulk).") var holdFile: String?

	func validate() throws {
		switch mode {
		case "serve":
			guard addressFile != nil, reportFile != nil, derpPort > 0 else {
				throw ValidationError("serve needs --derp-port, --address-file and --report-file")
			}
		case "bulk":
			guard address != nil, ["send", "receive"].contains(role), bytes > 0 else {
				throw ValidationError("bulk needs --address, a positive --bytes and --role send|receive")
			}
		default:
			throw ValidationError("mode is serve or bulk")
		}
	}
}
