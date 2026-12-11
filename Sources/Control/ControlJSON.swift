// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import Serialization
import SerializationJSON
import Synchronization

package enum ControlJSONError: Error, Equatable { case invalidJSON }

/// The model decoder records only the locations of opaque values. Resolve their
/// exact source text before publishing the model; normal fields need no byte index.
/// Go field rules: <doc:ControlModels#Go-field-rules>.
package enum ControlJSON {
	/// Decodes one control model from JSON bytes.
	/// - Parameters:
	///   - type: The model type to decode.
	///   - bytes: The complete JSON document.
	///   - onFailure: Receives a content-free ``ControlDecodeFailure``
	///     before ``ControlJSONError/invalidJSON`` is thrown.
	package static func decode<T: ControlValue>(
		_ type: T.Type,
		from bytes: Span<UInt8>,
		onFailure: (ControlDecodeFailure) -> Void = { _ in }
	) throws(ControlJSONError) -> T {
		var stage = ControlDecodeFailure.Stage.punctuation
		do {
			try GoJSONSyntax.validatePunctuation(bytes)
			stage = .model
			let decoded = try JSONDeserializer().deserialize(DecodedControl<T>.self, from: bytes.bytes)
			stage = .fragment
			if !decoded.requests.isEmpty {
				var scanner = ControlJSONFragmentScanner(
					bytes: bytes,
					requests: decoded.requests.map(\.path)
				)
				let ranges = try scanner.scan()
				for (request, range) in zip(decoded.requests, ranges) {
					let text = try String(copying: UTF8Span(validating: bytes.extracting(range)))
					try request.fragment.resolve(text)
				}
			}
			return decoded.value
		} catch {
			onFailure(ControlDecodeFailure(stage: stage, error: error))
			throw .invalidJSON
		}
	}

	package static func encode<T: ControlValue>(_ value: T) throws(ControlJSONError) -> [UInt8] {
		do {
			let encoded = EncodedControl(value: value)
			let bytes: GrowableSerializationBytes = try JSONSerializer(
				options: .init(withoutEscapingSlashes: true)
			).serialize(encoded)
			let requests = encoded.requests.withLock { $0 }
			let span = bytes.span
			guard !requests.isEmpty else {
				// Copy once into exactly sized storage through OutputSpan.
				return Array(capacity: span.count) { output in
					for index in span.indices { output.append(span[index]) }
				}
			}
			var scanner = ControlJSONFragmentScanner(bytes: span, requests: requests.map(\.path))
			let ranges = try scanner.scan()
			var result: [UInt8] = []
			result.reserveCapacity(span.count)
			var start = 0
			for (request, range) in zip(requests, ranges) {
				for index in start..<range.lowerBound { result.append(span[index]) }
				result.append(contentsOf: request.text.utf8)
				start = range.upperBound
			}
			for index in start..<span.count { result.append(span[index]) }
			return result
		} catch {
			throw .invalidJSON
		}
	}
}

// Module-internal so map diagnostics can share the envelope without coupling
// the reusable codec file to MapResponse. It never crosses the package boundary.
struct DecodedControl<Value: ControlValue>: JSONDeserializable {
	let value: Value
	let requests: [ControlDecodingContext.Request]

	static func deserialize<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D
	) throws(DeserializationError) -> Self {
		var context = ControlDecodingContext()
		let value = try Value.decode(from: decoder, context: &context)
		return Self(value: value, requests: context.requests)
	}
}

/// The upstream top-level encoder accepts a borrowing value rather than an inout
/// context. This envelope owns the small result registry for that one invocation.
private struct EncodedControl<Value: ControlValue>: ~Copyable, JSONSerializable {
	let value: Value
	let requests = Mutex<[ControlEncodingContext.Request]>([])

	func serialize(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable
	) throws(SerializationError) {
		var context = ControlEncodingContext()
		try value.encode(to: encoder, context: &context)
		requests.withLock { $0 = context.requests }
	}
}
