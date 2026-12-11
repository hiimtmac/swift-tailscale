// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import JSONSupport
import Serialization
import SerializationJSON
import PlatformFoundation

private protocol MeasuredInteger: JSONDeserializable {
	var measuredValue: Int32 { get }
}
extension Int32: MeasuredInteger {
	fileprivate var measuredValue: Int32 { self }
}
extension CheckedJSONInteger: MeasuredInteger where Value == Int32 {
	fileprivate var measuredValue: Int32 { value }
}

private struct IntegerInfo<Number: MeasuredInteger>: JSONDeserializable {
	let version: Number
	let rate: Number
	let burst: Number

	static func deserialize<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D
	) throws(DeserializationError) -> Self {
		try decoder.deserializeStruct { object throws(DeserializationError) in
			var version: Number?
			var rate: Number?
			var burst: Number?
			var field = 0
			try object.deserializeEachField { key throws(DeserializationError) in
				field =
					key.matches(JSONFieldName("version"))
					? 1
					: key.matches(JSONFieldName("tokenBucketBytesPerSecond"))
						? 2
						: key.matches(JSONFieldName("tokenBucketBytesBurst")) ? 3 : 0
			} andValue: { (value: consuming _) throws(DeserializationError) in
				switch field {
				case 1: version = try value.deserialize(Number.self)
				case 2: rate = try value.deserialize(Number.self)
				case 3: burst = try value.deserialize(Number.self)
				default: break
				}
			}
			guard let version, let rate, let burst else { throw .dataCorrupted() }
			return Self(version: version, rate: rate, burst: burst)
		}
	}
}

private struct FoundationIntegerInfo: Decodable {
	let version: Int32
	let tokenBucketBytesPerSecond: Int32
	let tokenBucketBytesBurst: Int32
}

@inline(never)
private func measureIntegers<Number: MeasuredInteger>(
	_ type: Number.Type,
	_ input: RawSpan
) -> Int {
	var total = 0
	for _ in 0..<128 {
		let info = try! JSONDeserializer().deserialize(IntegerInfo<Number>.self, from: input)
		total +=
			Int(info.version.measuredValue) + Int(info.rate.measuredValue)
			+ Int(info.burst.measuredValue)
		blackHole(info)
	}
	return total
}

@inline(never)
private func measureGoIntegers(_ input: Span<UInt8>) -> Int {
	var total = 0
	for _ in 0..<128 {
		try! GoJSONSyntax.validatePunctuation(input)
		let info = try! JSONDeserializer().deserialize(
			IntegerInfo<CheckedJSONInteger<Int32>>.self,
			from: input.bytes
		)
		total += Int(info.version.value) + Int(info.rate.value) + Int(info.burst.value)
		blackHole(info)
	}
	return total
}

@inline(never)
private func measureFoundationIntegers(_ input: Data) -> Int {
	var total = 0
	for _ in 0..<128 {
		let info = try! JSONDecoder().decode(FoundationIntegerInfo.self, from: input)
		total +=
			Int(info.version) + Int(info.tokenBucketBytesPerSecond) + Int(info.tokenBucketBytesBurst)
		blackHole(info)
	}
	return total
}

extension Runner {
	static func registerJSONIntegerBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		let text = #"{"version":2,"tokenBucketBytesPerSecond":65536,"tokenBucketBytesBurst":131072}"#
		let foundationInput = Data(text.utf8)
		let expected = 128 * (2 + 65_536 + 131_072)
		precondition(measureIntegers(Int32.self, text.utf8Span.span.bytes) == expected)
		precondition(
			measureIntegers(CheckedJSONInteger<Int32>.self, text.utf8Span.span.bytes) == expected
		)
		precondition(measureFoundationIntegers(foundationInput) == expected)
		precondition(measureGoIntegers(text.utf8Span.span) == expected)
		Benchmark("jsonInteger.unguarded", configuration: configuration) { _ in
			blackHole(measureIntegers(Int32.self, text.utf8Span.span.bytes))
		}
		Benchmark("jsonInteger.guarded", configuration: configuration) { _ in
			blackHole(measureIntegers(CheckedJSONInteger<Int32>.self, text.utf8Span.span.bytes))
		}
		Benchmark("jsonInteger.guardedWithPunctuation", configuration: configuration) { _ in
			blackHole(measureGoIntegers(text.utf8Span.span))
		}
		Benchmark("jsonInteger.foundation", configuration: configuration) { _ in
			blackHole(measureFoundationIntegers(foundationInput))
		}
	}
}
