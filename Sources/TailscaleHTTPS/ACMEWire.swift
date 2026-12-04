// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NewCodable

/// RFC 8555 models. No untrusted numeric conversions are needed by this flow.
enum ACMEWire {
	@JSONCodable
	struct Directory: Sendable {
		let newNonce: String
		let newAccount: String
		let newOrder: String
		let renewalInfo: String?
	}

	@JSONCodable
	struct Account: Sendable {
		let status: String
	}

	@JSONCodable
	struct AccountRequest: Sendable {
		let termsOfServiceAgreed: Bool
	}

	@JSONCodable
	struct Identifier: Sendable, Equatable {
		let type: String
		let value: String
	}

	@JSONDecodable
	struct OrderRequest: Sendable, JSONEncodable {
		let identifiers: [ACMEWire.Identifier]
		let replaces: String?

		func encode(to encoder: inout JSONDirectEncoder) throws(CodingError.Encoding) {
			try encoder.encodeDictionary { object throws(CodingError.Encoding) in
				try object.encode(key: "identifiers", value: identifiers)
				if let replaces { try object.encode(key: "replaces", value: replaces) }
			}
		}
	}

	@JSONCodable
	struct Order: Sendable {
		let status: String
		let identifiers: [ACMEWire.Identifier]
		let authorizations: [String]
		let finalize: String
		let certificate: String?
	}

	@JSONCodable
	struct Authorization: Sendable {
		let status: String
		let identifier: ACMEWire.Identifier
		let challenges: [ACMEWire.Challenge]
		let wildcard: Bool?
	}

	@JSONCodable
	struct Challenge: Sendable {
		let type: String
		let url: String
		let token: String
	}

	@JSONCodable
	struct Finalize: Sendable {
		let csr: String
	}

	@JSONCodable
	struct Problem: Sendable {
		let type: String
	}

	@JSONCodable
	struct JWK: Sendable {
		let crv: String
		let kty: String
		let x: String
		let y: String
	}

	struct Protected: Sendable, JSONEncodable {
		let alg: String
		let nonce: String
		let url: String
		let kid: String?
		let jwk: JWK?

		func encode(to encoder: inout JSONDirectEncoder) throws(CodingError.Encoding) {
			try encoder.encodeDictionary { object throws(CodingError.Encoding) in
				try object.encode(key: "alg", value: alg)
				try object.encode(key: "nonce", value: nonce)
				try object.encode(key: "url", value: url)
				if let kid { try object.encode(key: "kid", value: kid) }
				if let jwk { try object.encode(key: "jwk", value: jwk) }
			}
		}
	}

	@JSONCodable
	struct Signed: Sendable {
		let protected: String
		let payload: String
		let signature: String
	}

	@JSONCodable
	struct RenewalInfo: Sendable {
		let suggestedWindow: ACMEWire.Window
	}

	@JSONCodable
	struct Window: Sendable {
		let start: String
		let end: String
	}
}
