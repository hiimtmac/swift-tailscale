// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Serialization
import SerializationJSON

/// Where a control response failed to decode, without any of its content.
///
/// Responses carry keys, addresses and names, so this keeps only the failing
/// stage, the error kind, the byte offset and the shape of the coding path:
/// array positions are kept and every object or dictionary key becomes `.`.
/// Public errors stay ``ControlJSONError/invalidJSON``; see
/// <doc:ControlModels#Decode-failures>.
package struct ControlDecodeFailure: Equatable, Sendable, CustomStringConvertible {
	package enum Stage: String, Sendable {
		/// The length prefix of a map response frame.
		case frame
		/// Go's JSON punctuation rules, checked before decoding.
		case punctuation
		/// The model decoder.
		case model
		/// Locating opaque values that keep their exact source text.
		case fragment
	}

	/// Path components after this many are elided.
	package static let maximumPathComponents = 16

	package let stage: Stage
	/// The case name of the decoding error, without its associated text.
	package let kind: String
	package let byteOffset: Int?
	package let path: String

	package init(stage: Stage, kind: String, byteOffset: Int? = nil, path: String = "") {
		self.stage = stage
		self.kind = kind
		self.byteOffset = byteOffset
		self.path = path
	}

	init(stage: Stage, error: any Error) {
		guard let error = error as? DeserializationError else {
			self.init(stage: stage, kind: "invalidJSON")
			return
		}
		self.init(
			stage: stage,
			kind: Self.kind(of: error.kind),
			byteOffset: error.sourceLocation?.byteOffset,
			path: Self.shape(of: error.structurePath)
		)
	}

	package var description: String {
		var text = "stage=\(stage.rawValue) kind=\(kind)"
		if let byteOffset { text += " offset=\(byteOffset)" }
		if !path.isEmpty { text += " path=\(path)" }
		return text
	}

	private static func kind(of kind: DeserializationError.Kind) -> String {
		switch kind {
		case .typeMismatch: "typeMismatch"
		case .keyNotFound: "keyNotFound"
		case .valueNotFound: "valueNotFound"
		case .unknownKey: "unknownKey"
		case .dataCorrupted: "dataCorrupted"
		case .unsupportedType: "unsupportedType"
		case .custom: "custom"
		}
	}

	private static func shape(of path: StructurePath?) -> String {
		guard let components = path?.components else { return "" }
		var text = ""
		for component in components.prefix(maximumPathComponents) {
			switch component {
			case .index(let index): text += "[\(index)]"
			case .stringKey, .integerKey: text += "."
			}
		}
		if components.count > maximumPathComponents { text += "…" }
		return text
	}
}
