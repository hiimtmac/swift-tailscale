// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ArgumentParser
import PlatformFoundation

struct FetchArguments: ParsableArguments {
	@Argument(help: "The original HTTP or HTTPS destination URL.")
	var url: String

	@Option(help: "Number of requests, from 1 through 10000.")
	var requests: Int = 1

	@Option(help: "Concurrent workers, from 1 through 64; cannot exceed requests.")
	var concurrency: Int = 1

	@Flag(name: .customLong("fresh"), help: "Use a fresh connection for each request.")
	var freshConnections: Bool = false

	@Option(
		name: .customLong("bytes"),
		help: "Validate Hello's deterministic response body, from 1 through 1048576 bytes."
	)
	var expectedBytes: Int?

	mutating func validate() throws(ValidationError) {
		_ = try options()
	}

	func options() throws(ValidationError) -> FetchOptions {
		guard let destination = URL(string: url),
			destination.scheme == "http" || destination.scheme == "https",
			let host = destination.host, !host.isEmpty
		else { throw ValidationError("The destination must be an absolute HTTP or HTTPS URL with a host.") }
		guard (1...10_000).contains(requests) else {
			throw ValidationError("--requests must be between 1 and 10000.")
		}
		guard (1...64).contains(concurrency), concurrency <= requests else {
			throw ValidationError("--concurrency must be between 1 and 64 and cannot exceed --requests.")
		}
		if let expectedBytes, !(1...1_048_576).contains(expectedBytes) {
			throw ValidationError("--bytes must be between 1 and 1048576.")
		}
		return FetchOptions(
			url: destination,
			requests: requests,
			concurrency: concurrency,
			freshConnections: freshConnections,
			expectedBytes: expectedBytes
		)
	}
}
