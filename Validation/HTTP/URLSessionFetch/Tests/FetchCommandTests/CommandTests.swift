// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ArgumentParser
import Testing

@testable import Fetch
import PlatformFoundation

@Suite("Explicit Fetch CLI")
struct CommandTests {
	@Test("Browser enrollment defaults and explicit node settings")
	func tailnet() throws(any Error) {
		let defaults = try #require(
			Fetch.parseAsRoot(["tailnet", "https://hello.example:8443/path?q=1"]) as? TailnetCommand
		)
		#expect(try defaults.authorizationKey() == nil)
		#expect(defaults.controlURL == "https://controlplane.tailscale.com")
		#expect(try defaults.request.options().url.absoluteString == "https://hello.example:8443/path?q=1")
		let configured = try #require(
			Fetch.parseAsRoot([
				"tailnet", "http://hello.example/", "--auth-key", "test-key", "--control-url",
				"https://control.example/", "--hostname", "my-client",
			]) as? TailnetCommand
		)
		#expect(try configured.authorizationKey() == "test-key")
		#expect(configured.controlURL == "https://control.example/")
		#expect(configured.hostname == "my-client")
	}

	@Test("Direct mode preserves bounded workload options without enrollment")
	func direct() throws(any Error) {
		let command = try #require(
			Fetch.parseAsRoot([
				"direct", "--requests", "8", "--concurrency", "4", "--fresh", "--bytes", "1048576",
				"http://[::1]:8080/bytes/1048576",
			]) as? DirectCommand
		)
		let options = try command.request.options()
		#expect(options.requests == 8)
		#expect(options.concurrency == 4)
		#expect(options.freshConnections)
		#expect(options.expectedBytes == 1_048_576)
		#expect(options.url.absoluteString == "http://[::1]:8080/bytes/1048576")
	}

	@Test(
		"Reject invalid inputs and enrollment options in direct mode before networking",
		arguments: [
			["http://hello.example/"],
			["direct"],
			["direct", "file:///tmp/body"],
			["direct", "http:///"],
			["direct", "http://hello.example/", "--requests", "0"],
			["direct", "http://hello.example/", "--requests", "10001"],
			["direct", "http://hello.example/", "--concurrency", "2"],
			["direct", "http://hello.example/", "--requests", "100", "--concurrency", "65"],
			["direct", "http://hello.example/", "--bytes", "1048577"],
			["direct", "http://hello.example/", "--requests", "many"],
			["direct", "http://hello.example/", "--auth-key", "test-key"],
			["direct", "http://hello.example/", "--control-url", "https://control.example/"],
			["tailnet", "http://hello.example/", "--auth-key", ""],
			["tailnet", "http://hello.example/", "--auth-key-file", ""],
			["tailnet", "http://hello.example/", "--auth-key", "test-key", "--auth-key-file", "key.txt"],
			["tailnet", "http://hello.example/", "--control-url", "missing-host"],
			["tailnet", "http://hello.example/", "--hostname", " "],
		]
	)
	func invalid(arguments: [String]) {
		#expect(throws: (any Error).self) { try Fetch.parseAsRoot(arguments) }
	}

	@Test("Conflicting credential diagnostics do not print the supplied key")
	func credentialDiagnostic() {
		do {
			_ = try Fetch.parseAsRoot([
				"tailnet", "http://hello.example/", "--auth-key", "private-test-sentinel",
				"--auth-key-file", "key.txt",
			])
			Issue.record("Conflicting credential options were accepted")
		} catch {
			let message = Fetch.fullMessage(for: error)
			#expect(message.contains("Choose either --auth-key or --auth-key-file."))
			#expect(!message.contains("private-test-sentinel"))
		}
	}
}
