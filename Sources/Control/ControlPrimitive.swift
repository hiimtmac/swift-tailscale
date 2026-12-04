// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
public import NewCodable

package protocol ControlPrimitive: ControlScalar, JSONDecodable, JSONEncodable {}
extension ControlPrimitive {
	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		try decode(from: &decoder)
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try self.encode(to: &encoder)
	}
}

extension String: ControlPrimitive {}
extension Bool: ControlPrimitive {}

package protocol ControlIntegerValue: ControlScalar, FixedWidthInteger, JSONCodable, Sendable {}
extension ControlIntegerValue {
	package static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		try CheckedJSONInteger<Self>.decodeValue(from: &decoder)
	}

	package func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try self.encode(to: &encoder)
	}
}

extension Int: ControlIntegerValue {}
extension Int8: ControlIntegerValue {}
extension Int16: ControlIntegerValue {}
extension Int32: ControlIntegerValue {}
extension Int64: ControlIntegerValue {}
extension Int128: ControlIntegerValue {}
extension UInt: ControlIntegerValue {}
extension UInt8: ControlIntegerValue {}
extension UInt16: ControlIntegerValue {}
extension UInt32: ControlIntegerValue {}
extension UInt64: ControlIntegerValue {}
extension UInt128: ControlIntegerValue {}
