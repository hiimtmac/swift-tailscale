// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
import JSONSupport
import NewCodable

struct CertificateDNSResponse: ControlValue {
	static func decode<D: JSONDecoderProtocol & ~Escapable>(
		from decoder: inout D,
		context: inout ControlDecodingContext
	) throws(CodingError.Decoding) -> Self {
		if try decoder.decodeNil() { return Self() }
		try decoder.decodeStruct { object throws(CodingError.Decoding) in
			try object.decodeEachField { _ in
			} andValue: { value throws(CodingError.Decoding) in
				_ = try value.decode(JSONIgnoredValue.self)
			}
		}
		return Self()
	}

	func encode(
		to encoder: inout JSONDirectEncoder,
		context: inout ControlEncodingContext
	) throws(CodingError.Encoding) {
		try encoder.encodeDictionary { _ in }
	}
}
