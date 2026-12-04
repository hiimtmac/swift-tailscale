// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import NIOCore
import NIOEmbedded
import NIOHTTP1
import Testing

@testable import Control

@Suite("Control response collection")
struct ControlHTTPResponseTests {
	@Test("Informational headers and fragmented body retain exact bytes")
	func response() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.testingEventLoop.executeInContext {
			try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
				wrappingChannelSynchronously: channel
			)
		}
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1))
		let parts: [HTTPClientResponsePart] = [
			.head(HTTPResponseHead(version: .http2, status: .continue)), .end(nil),
			.head(HTTPResponseHead(version: .http2, status: .ok)),
			.body(ByteBuffer(string: "ab")), .body(ByteBuffer(string: "cd")), .end(nil),
		]
		for part in parts { try await channel.writeInbound(part) }
		try await socket.executeThenClose { inbound, _ async throws in
			#expect(
				try await ControlHTTPResponse.collect(inbound, maximumBytes: 4)
					== ByteBuffer(string: "abcd")
			)
		}
	}

	@Test(
		"Oversized bodies and failed HTTP statuses terminate without collecting more",
		arguments: [false, true]
	)
	func failures(status: Bool) async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.testingEventLoop.executeInContext {
			try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
				wrappingChannelSynchronously: channel
			)
		}
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1))
		try await channel.writeInbound(
			HTTPClientResponsePart.head(
				HTTPResponseHead(version: .http2, status: status ? .forbidden : .ok)
			)
		)
		try await channel.writeInbound(HTTPClientResponsePart.body(ByteBuffer(string: "12345")))
		_ = try await socket.executeThenClose { inbound, _ async throws in
			await #expect(throws: status ? RegistrationError.httpStatus(403) : .responseTooLarge) {
				try await ControlHTTPResponse.collect(inbound, maximumBytes: 4)
			}
		}
	}
}
