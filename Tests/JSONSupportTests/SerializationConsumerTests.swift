// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Serialization
import SerializationJSON
import Testing

// These are integration checks under the project's full language settings.
// The upstream implementation and its tests are preserved separately.
@Suite("swift-serialization strict Swift consumer")
struct JSONConsumerTests {
	@JSONSerializable @JSONDeserializable
	struct ClientInfo: Equatable {
		let version: Int
		@SerializedName("CanAckPings") let canAckPings: Bool
	}

	@JSONSerializable @JSONDeserializable
	struct ServerInfo: Equatable {
		@DeserializationDefault(0) let version: Int
		@SerializedName("TokenBucketBytesPerSecond")
		@DeserializationAlias("tokenBucketBytesPerSecond")
		@DeserializationDefault(0)
		let rate: Int
	}

	@Test("macros emit the requested wire keys and owned bytes round-trip")
	func clientInfoRoundTrip() throws {
		let info = ClientInfo(version: 2, canAckPings: false)
		let encoded: GrowableSerializationBytes = try JSONSerializer().serialize(info)
		#expect(
			try String(copying: UTF8Span(validating: encoded.span))
				== "{\"version\":2,\"CanAckPings\":false}"
		)
		let decoded = try JSONDeserializer().deserialize(ClientInfo.self, from: encoded.bytes)
		#expect(decoded == info)
	}

	@Test("missing fields use declared defaults")
	func defaults() throws {
		let decoded = try JSONDeserializer().deserialize(ServerInfo.self, from: "{}".utf8Span)
		#expect(decoded == ServerInfo(version: 0, rate: 0))
	}

	@Test(
		"declared aliases accept both field spellings",
		arguments: [
			"{\"version\":2,\"TokenBucketBytesPerSecond\":65536}",
			"{\"version\":2,\"tokenBucketBytesPerSecond\":65536}",
		]
	)
	func aliases(json: String) throws {
		let decoded = try JSONDeserializer().deserialize(ServerInfo.self, from: json.utf8Span)
		#expect(decoded == ServerInfo(version: 2, rate: 65_536))
	}

	@Test("unknown nested values are skipped")
	func unknownFields() throws {
		let json = "{\"future\":{\"nested\":[null,true,\"value\"]},\"version\":2}"
		let decoded = try JSONDeserializer().deserialize(ServerInfo.self, from: json.utf8Span)
		#expect(decoded == ServerInfo(version: 2, rate: 0))
	}

	@Test(
		"malformed and mistyped inputs throw typed decoding errors",
		arguments: ["", "{", "{\"version\":}", "{\"version\":\"two\"}", "{}false"]
	)
	func rejectsMalformed(json: String) {
		#expect(throws: DeserializationError.self) {
			try JSONDeserializer().deserialize(ServerInfo.self, from: json.utf8Span)
		}
	}
}
