// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
import Serialization
import SerializationJSON

/// Cost decomposition for the live codec. Unlike the former whole-document
/// index, only exact opaque fragment locations need a second scan.
package enum ControlJSONDiagnostics {
	package static func syntax(_ bytes: Span<UInt8>) throws(ControlJSONError) -> Int {
		do {
			try GoJSONSyntax.validatePunctuation(bytes)
			_ = try JSONDeserializer().deserialize(JSONIgnoredValue.self, from: bytes.bytes)
			return bytes.count
		} catch {
			throw .invalidJSON
		}
	}

	/// Benchmark setup outside the timed fragment-extraction operation.
	package static func fragmentPaths(_ bytes: Span<UInt8>) throws(ControlJSONError) -> [[Int]] {
		do {
			try GoJSONSyntax.validatePunctuation(bytes)
			let value = try JSONDeserializer().deserialize(DecodedControl<MapResponse>.self, from: bytes.bytes)
			return value.requests.map(\.path)
		} catch {
			throw .invalidJSON
		}
	}

	package static func indexValidated(
		_ bytes: Span<UInt8>,
		paths: [[Int]]
	) throws(ControlJSONError) -> Int {
		var scanner = ControlJSONFragmentScanner(bytes: bytes, requests: paths)
		return try scanner.scan().count
	}
}
