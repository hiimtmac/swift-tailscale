// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ArgumentParser

struct TunnelArguments: ParsableCommand {
	static let configuration = CommandConfiguration(commandName: "TunnelInterop")

	@Flag(help: "Wait for the stock WireGuard peer to initiate the exchange.")
	var responder = false
}
