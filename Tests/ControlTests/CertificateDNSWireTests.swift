// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import Control
@testable import ControlNative
import Keys
import Serialization
import SerializationJSON
import NIOCore
import NIOEmbedded
import NIOHTTP1
import Testing

@Suite("tailcfg.SetDNSRequest / controlclient.setDNSNoise")
struct CertificateDNSWireTests {
	@Test("setDNSNoise requires exactly HTTP 200", arguments: [200, 201, 204, 403])
	func status(code: Int) async throws(any Error) {
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.testingEventLoop.executeInContext {
			try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(wrappingChannelSynchronously: channel)
		}
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1))
		try await channel.writeInbound(
			HTTPClientResponsePart.head(.init(version: .http2, status: .init(statusCode: code)))
		)
		try await channel.writeInbound(HTTPClientResponsePart.body(ByteBuffer(string: "{}")))
		try await channel.writeInbound(HTTPClientResponsePart.end(nil))
		try await socket.executeThenClose { inbound, _ in
			if code == 200 {
				let body = try await ControlHTTPResponse.collect(inbound, maximumBytes: 4096, requiredStatus: 200)
				#expect(body == ByteBuffer(string: "{}"))
			} else {
				await #expect(throws: RegistrationError.httpStatus(code)) {
					try await ControlHTTPResponse.collect(inbound, maximumBytes: 4096, requiredStatus: 200)
				}
			}
		}
	}

	@Test("Noise request carries the node key, capability version, and TXT challenge")
	func request() throws(any Error) {
		let key = NodePublicKey(bytes: InlineArray(repeating: 1))
		let request = CertificateDNSRequest(nodeKey: key, name: "node.ts.net", value: "base64url-proof")
		let encoded: GrowableSerializationBytes = try JSONSerializer().serialize(request)
		let text = try String(copying: UTF8Span(validating: encoded.span))
		#expect(
			text
				== "{\"Version\":152,\"NodeKey\":\"\(key.description)\",\"Name\":\"_acme-challenge.node.ts.net\",\"Type\":\"TXT\",\"Value\":\"base64url-proof\"}"
		)
	}

	@Test("Go empty response accepts objects and null", arguments: ["{}", "null", "{\"future\":[1,true,null]}"])
	func response(text: String) throws(any Error) {
		_ = try ControlJSON.decode(CertificateDNSResponse.self, from: text.utf8Span.span)
	}

	@Test("malformed and nonobject responses fail", arguments: ["", "[]", "false", "1", "{}garbage", "{\"a\":}"])
	func invalidResponse(text: String) {
		#expect(throws: ControlJSONError.self) {
			try ControlJSON.decode(CertificateDNSResponse.self, from: text.utf8Span.span)
		}
	}
}
