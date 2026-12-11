// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport
package import Serialization
public import SerializationJSON

package protocol ControlPrimitive: ControlScalar, JSONDeserializable, JSONSerializable {}
extension ControlPrimitive {
	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try deserialize(from: decoder)
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try self.serialize(to: encoder)
	}
}

extension String: ControlPrimitive {}
extension Bool: ControlPrimitive {}

package protocol ControlIntegerValue: ControlScalar, FixedWidthInteger, JSONSerializable & JSONDeserializable, Sendable
{}
extension ControlIntegerValue {
	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try CheckedJSONInteger<Self>.decodeValue(from: decoder)
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try self.serialize(to: encoder)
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
