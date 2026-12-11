// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ArgumentParser
import TailscaleURLSession

@main
struct Fetch: AsyncParsableCommand {
	static let configuration = CommandConfiguration(
		commandName: "fetch",
		abstract: "Fetch HTTP over an embedded tailnet node or ordinary OS networking.",
		subcommands: [TailnetCommand.self, DirectCommand.self]
	)

	static func requireNativeProxy() throws(URLSessionProxyError) {
		#if !canImport(Network)
			throw .platformUnsupported
		#endif
	}
}
