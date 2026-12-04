// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Standalone Swift toolchain diagnostic; see docs/KNOWN-ISSUES.md.
// Payload is immutable and checked Sendable; its initializer is its only writer.
final class Payload: Sendable {
	let value: Int

	init(_ value: Int) {
		self.value = value
	}
}

@main
struct ContinuationPublicationProbe {
	static func main() async throws {
		try await exercise()
	}

	// Async main runs on the main actor. Exercise worker-executor handoffs instead;
	// keeping the diagnostic on the main actor did not expose the original report.
	@concurrent
	static func exercise() async throws {
		let tickets = AsyncStream<(Int, CheckedContinuation<Payload, any Error>)>.makeStream()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				for await (value, continuation) in tickets.stream {
					continuation.resume(returning: Payload(value))
				}
			}
			for value in 0..<20_000 {
				let actual: Payload = try await withCheckedThrowingContinuation { continuation in
					tickets.continuation.yield((value, continuation))
				}
				precondition(actual.value == value)
			}
			tickets.continuation.finish()
			try await group.waitForAll()
		}
		print("20,000 checked continuation handoffs completed")
	}
}
