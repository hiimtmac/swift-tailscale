// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Selected-provider cases retained from the retired JSONComparison experiment.
import Serialization
import SerializationJSON
import Testing

@JSONSerializable @JSONDeserializable
struct RegressionServerInfo {
	let version: Int32
	let tokenBucketBytesPerSecond: Int32?
	let tokenBucketBytesBurst: Int32?
}

@JSONSerializable @JSONDeserializable
struct RegressionClientInfo {
	@SerializedName("can_ack_pings") let canAckPings: Bool
	@SerializedName("is_prober") let isProber: Bool
	@SerializedName("mesh_key") let meshKey: String
	let version: Int32
}

@Suite("swift-serialization retained compatibility regressions")
struct SerializationRegressionTests {
	static let plain =
		#"{"version":2,"tokenBucketBytesPerSecond":65536,"tokenBucketBytesBurst":131072}"#
	static let unknown =
		#"{"future":{"nested":[null,true,"value"]},"version":2,"tokenBucketBytesPerSecond":65536,"tokenBucketBytesBurst":131072}"#

	@Test(arguments: [plain, unknown])
	func valid(json: String) throws {
		let info = try JSONDeserializer().deserialize(RegressionServerInfo.self, from: json.utf8Span)
		#expect(info.version == 2)
		#expect(info.tokenBucketBytesPerSecond == 65_536)
		#expect(info.tokenBucketBytesBurst == 131_072)
	}

	@Test(arguments: [
		#"{"version":2}"#, #"{"version":2,"tokenBucketBytesBurst":null}"#,
		#"{"version":2,"tokenBucketBytesBurst":-2147483648}"#,
		#"{"version":2,"tokenBucketBytesBurst":2147483647}"#,
	])
	func optionalAndRange(json: String) throws {
		#expect(
			try JSONDeserializer().deserialize(RegressionServerInfo.self, from: json.utf8Span).version == 2
		)
	}

	@Test(arguments: [
		"", "{", "[]", "null", "{}", #"{"version":"two"}"#,
		#"{"version":true}"#, #"{"version":2.5}"#,
		#"{"version":2}false"#, #"{"version":2}{"version":3}"#,
	])
	func invalid(json: String) {
		// Overflow cases stay in bounded subprocesses, outside this test process.
		#expect(throws: (any Error).self) {
			try JSONDeserializer().deserialize(RegressionServerInfo.self, from: json.utf8Span)
		}
	}

	@Test func truncation() {
		let bytes = Array(Self.plain.utf8)
		for length in 0..<bytes.count {
			#expect(throws: (any Error).self) {
				try JSONDeserializer().deserialize(
					RegressionServerInfo.self,
					from: bytes.span.extracting(0..<length).bytes
				)
			}
		}
	}

	@Test(arguments: ["", "hello", "héllo 🔑", "quote\" slash\\ newline\n", "longUnicode"])
	func strings(text: String) throws {
		let meshKey = text == "longUnicode" ? String(repeating: "é", count: 8192) : text
		let input = RegressionClientInfo(
			canAckPings: true,
			isProber: false,
			meshKey: meshKey,
			version: 2
		)
		let bytes: GrowableSerializationBytes = try JSONSerializer().serialize(input)
		let result = try JSONDeserializer().deserialize(RegressionClientInfo.self, from: bytes.bytes)
		#expect(
			result.meshKey == meshKey && result.version == 2 && result.canAckPings && !result.isProber
		)
	}
}
