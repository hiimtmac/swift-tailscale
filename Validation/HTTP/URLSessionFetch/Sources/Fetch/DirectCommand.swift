// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Foundation
#if canImport(FoundationNetworking)
	import FoundationNetworking
#endif
import ArgumentParser

struct DirectCommand: AsyncParsableCommand {
	static let configuration = CommandConfiguration(
		commandName: "direct",
		abstract: "Fetch using ordinary OS networking, including an existing Tailscale connection."
	)

	@OptionGroup var request: FetchArguments

	mutating func run() async throws(any Error) {
		let options = try request.options()
		let session = URLSession(configuration: HTTPRequests.configuration())
		defer { session.invalidateAndCancel() }
		try await HTTPRequests(options: options, session: session).run()
	}
}
