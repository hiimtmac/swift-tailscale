// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Same payloads as pinned ts_derp; this measures JSON, not the future handshake.
import Benchmark
import Serialization
import SerializationJSON

@JSONSerializable @JSONDeserializable
private struct JSONServerInfo {
	let version: Int32
	let tokenBucketBytesPerSecond: Int32?
	let tokenBucketBytesBurst: Int32?
}

@JSONSerializable @JSONDeserializable
private struct JSONClientInfo {
	@SerializedName("can_ack_pings") let canAckPings: Bool
	@SerializedName("is_prober") let isProber: Bool
	@SerializedName("mesh_key") let meshKey: String
	let version: Int32
}

@inline(never)
private func decodeJSONInfo(_ input: UTF8Span) -> Int {
	var total = 0
	for _ in 0..<128 {
		let info = try! JSONDeserializer().deserialize(JSONServerInfo.self, from: input)
		total +=
			Int(info.version) + Int(info.tokenBucketBytesPerSecond!) + Int(info.tokenBucketBytesBurst!)
		blackHole(info)
	}
	return total
}

@inline(never)
private func encodeJSONInfo(_ info: borrowing JSONClientInfo) -> Int {
	var total = 0
	for _ in 0..<128 {
		let output: GrowableSerializationBytes = try! JSONSerializer().serialize(info)
		let bytes = output.span
		total += bytes.count + Int(bytes[0]) + Int(bytes[bytes.count - 1])
		blackHole(total)
	}
	return total
}

@inline(never)
private func rejectJSONInfo(_ input: UTF8Span) -> Int {
	var total = 0
	for _ in 0..<128 {
		do { try blackHole(JSONDeserializer().deserialize(JSONServerInfo.self, from: input)) } catch {
			total += 1
			blackHole(error)
		}
	}
	return total
}

extension Runner {
	static func registerNewCodableBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		let plain =
			"{\"version\":2,\"tokenBucketBytesPerSecond\":65536,\"tokenBucketBytesBurst\":131072}"
		let unknown =
			"{\"future\":{\"nested\":[null,true,\"value\"]},\"version\":2,\"tokenBucketBytesPerSecond\":65536,\"tokenBucketBytesBurst\":131072}"
		for (name, input) in [("decodeInfo", plain), ("decodeInfoUnknown", unknown)] {
			precondition(decodeJSONInfo(input.utf8Span) == 128 * (2 + 65_536 + 131_072))
			Benchmark("newcodable.\(name)", configuration: configuration) { _ in
				blackHole(decodeJSONInfo(input.utf8Span))
			}
		}
		let info = JSONClientInfo(canAckPings: true, isProber: false, meshKey: "", version: 2)
		let expected = "{\"can_ack_pings\":true,\"is_prober\":false,\"mesh_key\":\"\",\"version\":2}"
		let encoded: GrowableSerializationBytes = try! JSONSerializer().serialize(info)
		precondition(String(copying: try! UTF8Span(validating: encoded.span)) == expected)
		precondition(encodeJSONInfo(info) == 128 * (expected.utf8.count + 123 + 125))
		Benchmark("newcodable.encodeInfo", configuration: configuration) { _ in
			blackHole(encodeJSONInfo(info))
		}
		let invalid = "{\"version\":\"two\"}"
		precondition(rejectJSONInfo(invalid.utf8Span) == 128)
		Benchmark("newcodable.rejectInfo", configuration: configuration) { _ in
			blackHole(rejectJSONInfo(invalid.utf8Span))
		}
	}
}
