// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Serialization
import SerializationJSON

/// RFC 8555 models. No untrusted numeric conversions are needed by this flow.
enum ACMEWire {
	@JSONSerializable @JSONDeserializable
	struct Directory: Sendable {
		let newNonce: String
		let newAccount: String
		let newOrder: String
		let renewalInfo: String?
	}

	@JSONSerializable @JSONDeserializable
	struct Account: Sendable {
		let status: String
	}

	@JSONSerializable @JSONDeserializable
	struct AccountRequest: Sendable {
		let termsOfServiceAgreed: Bool
	}

	@JSONSerializable @JSONDeserializable
	struct Identifier: Sendable, Equatable {
		let type: String
		let value: String
	}

	@JSONDeserializable
	struct OrderRequest: Sendable, JSONSerializable {
		let identifiers: [ACMEWire.Identifier]
		let replaces: String?

		func serialize(
			to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable
		) throws(SerializationError) {
			try encoder.serializeDictionary { object throws(SerializationError) in
				try object.serialize(key: "identifiers", value: identifiers)
				if let replaces { try object.serialize(key: "replaces", value: replaces) }
			}
		}
	}

	@JSONSerializable @JSONDeserializable
	struct Order: Sendable {
		let status: String
		let identifiers: [ACMEWire.Identifier]
		let authorizations: [String]
		let finalize: String
		let certificate: String?
	}

	@JSONSerializable @JSONDeserializable
	struct Authorization: Sendable {
		let status: String
		let identifier: ACMEWire.Identifier
		let challenges: [ACMEWire.Challenge]
		let wildcard: Bool?
	}

	@JSONSerializable @JSONDeserializable
	struct Challenge: Sendable {
		let type: String
		let url: String
		let token: String
	}

	@JSONSerializable @JSONDeserializable
	struct Finalize: Sendable {
		let csr: String
	}

	@JSONSerializable @JSONDeserializable
	struct Problem: Sendable {
		let type: String
	}

	@JSONSerializable @JSONDeserializable
	struct JWK: Sendable {
		let crv: String
		let kty: String
		let x: String
		let y: String
	}

	struct Protected: Sendable, JSONSerializable {
		let alg: String
		let nonce: String
		let url: String
		let kid: String?
		let jwk: JWK?

		func serialize(
			to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable
		) throws(SerializationError) {
			try encoder.serializeDictionary { object throws(SerializationError) in
				try object.serialize(key: "alg", value: alg)
				try object.serialize(key: "nonce", value: nonce)
				try object.serialize(key: "url", value: url)
				if let kid { try object.serialize(key: "kid", value: kid) }
				if let jwk { try object.serialize(key: "jwk", value: jwk) }
			}
		}
	}

	@JSONSerializable @JSONDeserializable
	struct Signed: Sendable {
		let protected: String
		let payload: String
		let signature: String
	}

	@JSONSerializable @JSONDeserializable
	struct RenewalInfo: Sendable {
		let suggestedWindow: ACMEWire.Window
	}

	@JSONSerializable @JSONDeserializable
	struct Window: Sendable {
		let start: String
		let end: String
	}
}
