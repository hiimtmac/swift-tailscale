// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import NIOCore
import NIOEmbedded
import NIOHTTP1
// Behavior: tailscale.com v1.104.5 control/controlclient/direct.go (parseRateLimitError,
// isRateLimitedResponse) and auto.go (maxRetryWindow).
import PlatformFoundation
import Testing

@testable import Control

@Suite("Control rate limits")
struct ControlRetryAfterTests {
	private let now = Date(timeIntervalSince1970: 1_445_412_480)

	@Test("429 always, 503 only with Retry-After, other statuses never")
	func classification() {
		#expect(ControlRetryAfter.isRateLimited(status: 429, retryAfter: nil))
		#expect(ControlRetryAfter.isRateLimited(status: 503, retryAfter: "3"))
		#expect(!ControlRetryAfter.isRateLimited(status: 503, retryAfter: nil))
		// Go's Header.Get returns "" for a present but empty header.
		#expect(!ControlRetryAfter.isRateLimited(status: 503, retryAfter: ""))
		#expect(!ControlRetryAfter.isRateLimited(status: 500, retryAfter: "3"))
	}

	@Test("Seconds and HTTP dates are honoured; invalid values fall back to 5–10 s; waits cap at 5 minutes")
	func delays() {
		#expect(ControlRetryAfter.delay(retryAfter: "7", now: now, jitter: 0) == .seconds(7))
		#expect(
			ControlRetryAfter.delay(retryAfter: "Wed, 21 Oct 2015 07:29:00 GMT", now: now, jitter: 0) == .seconds(60)
		)
		#expect(ControlRetryAfter.delay(retryAfter: nil, now: now, jitter: 0) == .seconds(5))
		#expect(ControlRetryAfter.delay(retryAfter: "soon", now: now, jitter: 0.5) == .milliseconds(7_500))
		#expect(ControlRetryAfter.delay(retryAfter: "0", now: now, jitter: 0) == .seconds(5))
		#expect(ControlRetryAfter.delay(retryAfter: "3601", now: now, jitter: 0) == .seconds(5))
		#expect(ControlRetryAfter.delay(retryAfter: "1800", now: now, jitter: 0) == ControlRetryAfter.maximum)
	}

	@Test("A rate-limited /machine/ response is reported with its delay; the key fetch opts out")
	func collection() async throws {
		for recognizes in [true, false] {
			let channel = NIOAsyncTestingChannel()
			let socket = try await channel.testingEventLoop.executeInContext {
				try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
					wrappingChannelSynchronously: channel
				)
			}
			try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1))
			var head = HTTPResponseHead(version: .http2, status: .tooManyRequests)
			head.headers.add(name: "Retry-After", value: "9")
			try await channel.writeInbound(HTTPClientResponsePart.head(head))
			try await socket.executeThenClose { inbound, _ async throws in
				let expected: RegistrationError = recognizes ? .rateLimited(retryAfter: .seconds(9)) : .httpStatus(429)
				await #expect(throws: expected) {
					_ = try await ControlHTTPResponse.collect(
						inbound,
						maximumBytes: 64,
						recognizesRateLimits: recognizes
					)
				}
			}
		}
	}
}
