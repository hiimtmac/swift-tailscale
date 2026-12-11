// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
@testable import ControlNative
import Crypto
import Serialization
import SerializationJSON
import NIOCore
import NIOHTTP1
import PlatformFoundation
import SwiftASN1
@_spi(AdapterSupport) @testable import TailscaleHTTPS
import Testing
import X509

/// A local RFC 8555 peer verifies JWS signatures and DNS proof before signing a
/// CSR. It never calls an external CA or installs a system trust root.
actor FixtureAuthority {
	static let base = "https://ca.invalid"
	var baseURL = FixtureAuthority.base
	let name: String
	let rootKey: P256.Signing.PrivateKey
	let root: Certificate
	let baseline: Date
	let now: @Sendable () -> Date
	let dnsVisibilityDelay: TimeInterval
	var accountKey: P256.Signing.PublicKey?
	var issued = 0
	var accountRegistrations = 0
	var generation = 0
	var status = "pending"
	var chain = ""
	var record: String?
	var dnsVisibleAt: Date?
	var challengeAccepted = false
	var failOrders = false
	var badNonceOnce = false
	var invalidIdentifier = false
	var pendingForever = false
	var pastRenewalWindow = false
	/// Answer an order that carries `replaces` with 409 alreadyReplaced.
	var rejectReplaces = false
	var rejectedReplaces = 0
	var availableNonces: Set<String> = []

	init(
		name: String = "node.ts.net",
		now: @escaping @Sendable () -> Date = { Date() },
		dnsVisibilityDelay: TimeInterval = 0
	) throws(any Error) {
		self.name = name
		self.now = now
		self.dnsVisibilityDelay = dnsVisibilityDelay
		self.baseline = now()
		let key = P256.Signing.PrivateKey()
		self.rootKey = key
		let subject = try DistinguishedName { CommonName("swift-tailscale test CA") }
		self.root = try Certificate(
			version: .v3,
			serialNumber: .init(1),
			publicKey: .init(key.publicKey),
			notValidBefore: now().addingTimeInterval(-86400),
			notValidAfter: now().addingTimeInterval(86400),
			issuer: subject,
			subject: subject,
			signatureAlgorithm: .ecdsaWithSHA256,
			extensions: Certificate.Extensions {
				Critical(BasicConstraints.isCertificateAuthority(maxPathLength: nil))
				KeyUsage(keyCertSign: true)
			},
			issuerPrivateKey: .init(key)
		)
	}

	func configure(
		failOrders: Bool = false,
		badNonceOnce: Bool = false,
		invalidIdentifier: Bool = false,
		pendingForever: Bool = false,
		pastRenewalWindow: Bool = false,
		rejectReplaces: Bool = false
	) {
		self.rejectReplaces = rejectReplaces
		self.failOrders = failOrders
		self.badNonceOnce = badNonceOnce
		self.invalidIdentifier = invalidIdentifier
		self.pendingForever = pendingForever
		self.pastRenewalWindow = pastRenewalWindow
	}

	func setBaseURL(_ url: String) {
		baseURL = url
	}

	func publish(_ value: String) {
		record = value
		dnsVisibleAt = now().addingTimeInterval(dnsVisibilityDelay)
	}

	func request(
		url: String,
		method: HTTPMethod,
		body: ByteBuffer?
	) throws(ManagedHTTPSError) -> CertificateHTTP.Response {
		do {
			let path = String(url.dropFirst(baseURL.count))
			if method == .GET, path == "/directory" {
				return try response(
					ACMEWire.Directory(
						newNonce: baseURL + "/nonce",
						newAccount: baseURL + "/account",
						newOrder: baseURL + "/new-order",
						renewalInfo: pastRenewalWindow ? baseURL + "/renewal" : nil
					)
				)
			}
			if method == .GET, path.hasPrefix("/renewal/") {
				#expect(path == "/renewal/AQID.gA")
				return response(
					bytes: Array(
						"{\"suggestedWindow\":{\"start\":\"2020-01-01T00:00:00Z\",\"end\":\"2020-01-02T00:00:00Z\"}}"
							.utf8
					),
					status: 200
				)
			}
			if method == .HEAD, path == "/nonce" { return response(bytes: [], status: 200) }
			guard method == .POST, let body else { throw ManagedHTTPSError.invalidResponse }
			let signed = try ACMECoding.decode(ACMEWire.Signed.self, from: Array(body.readableBytesView))
			let protected = try ACMECoding.decode(Protected.self, from: Self.unbase64(signed.protected))
			#expect(protected.alg == "ES256")
			#expect(protected.url == url)
			#expect(availableNonces.remove(protected.nonce) != nil)
			let key: P256.Signing.PublicKey
			if path == "/account" {
				#expect(protected.kid == nil)
				let jwk = try #require(protected.jwk)
				key = try P256.Signing.PublicKey(x963Representation: [4] + Self.unbase64(jwk.x) + Self.unbase64(jwk.y))
				if let accountKey { #expect(key.rawRepresentation == accountKey.rawRepresentation) }
				accountKey = key
			} else {
				#expect(protected.jwk == nil)
				#expect(protected.kid == baseURL + "/account/1")
				key = try #require(accountKey)
			}
			let signature = try P256.Signing.ECDSASignature(rawRepresentation: Self.unbase64(signed.signature))
			#expect(key.isValidSignature(signature, for: Array((signed.protected + "." + signed.payload).utf8)))
			if badNonceOnce {
				badNonceOnce = false
				return try response(ACMEWire.Problem(type: "urn:ietf:params:acme:error:badNonce"), status: 400)
			}
			let payload = try Self.unbase64(signed.payload)
			switch path {
			case "/account":
				let account = try ACMECoding.decode(ACMEWire.AccountRequest.self, from: payload)
				#expect(account.termsOfServiceAgreed)
				accountRegistrations += 1
				return try response(ACMEWire.Account(status: "valid"), status: 201, location: "/account/1")
			case "/new-order":
				if failOrders {
					return try response(
						ACMEWire.Problem(type: "urn:ietf:params:acme:error:rateLimited"),
						status: 429,
						retry: "120"
					)
				}
				let order = try ACMECoding.decode(ACMEWire.OrderRequest.self, from: payload)
				#expect(order.identifiers == [.init(type: "dns", value: name)])
				if rejectReplaces, order.replaces != nil {
					rejectedReplaces += 1
					return try response(
						ACMEWire.Problem(type: "urn:ietf:params:acme:error:alreadyReplaced"),
						status: 409
					)
				}
				status = "pending"
				challengeAccepted = false
				record = nil
				dnsVisibleAt = nil
				return try response(orderValue(), status: 201, location: "/order/1")
			case "/auth/1":
				#expect(payload.isEmpty)
				return try response(
					ACMEWire.Authorization(
						status: "pending",
						identifier: .init(type: "dns", value: invalidIdentifier ? "other.ts.net" : name),
						challenges: [.init(type: "dns-01", url: baseURL + "/challenge/1", token: "synthetic-token")],
						wildcard: false
					)
				)
			case "/challenge/1":
				#expect(String(decoding: payload, as: UTF8.self) == "{}")
				let bytes = key.x963Representation
				let canonical =
					"{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"\(ACMECoding.base64(bytes[1..<33]))\",\"y\":\"\(ACMECoding.base64(bytes[33..<65]))\"}"
				let thumbprint = ACMECoding.base64(SHA256.hash(data: Array(canonical.utf8)))
				let expected = ACMECoding.base64(SHA256.hash(data: Array(("synthetic-token." + thumbprint).utf8)))
				if let dnsVisibleAt, now() < dnsVisibleAt {
					return try response(ACMEWire.Problem(type: "urn:ietf:params:acme:error:dns"), status: 400)
				}
				#expect(record == expected)
				challengeAccepted = true
				status = pendingForever ? "pending" : "ready"
				return response(bytes: Array("{}".utf8), status: 200)
			case "/order/1":
				#expect(payload.isEmpty)
				return try response(orderValue())
			case "/finalize/1":
				#expect(challengeAccepted)
				let finalization = try ACMECoding.decode(ACMEWire.Finalize.self, from: payload)
				let csr = try CertificateSigningRequest(derEncoded: Self.unbase64(finalization.csr))
				#expect(csr.publicKey.isValidSignature(csr.signature, for: csr))
				#expect(try csr.subject == (DistinguishedName { CommonName(name) }))
				let certificate = try Certificate(
					version: .v3,
					serialNumber: pastRenewalWindow ? .init(bytes: [0, 0x80]) : .init(issued + 2),
					publicKey: csr.publicKey,
					notValidBefore: baseline.addingTimeInterval(-60),
					notValidAfter: now().addingTimeInterval(120),
					issuer: root.subject,
					subject: csr.subject,
					signatureAlgorithm: .ecdsaWithSHA256,
					extensions: Certificate.Extensions {
						SubjectAlternativeNames([.dnsName(name)])
						KeyUsage(digitalSignature: true)
						try ExtendedKeyUsage([.serverAuth])
						if pastRenewalWindow { AuthorityKeyIdentifier(keyIdentifier: [1, 2, 3]) }
					},
					issuerPrivateKey: .init(rootKey)
				)
				issued += 1
				chain = try certificate.serializeAsPEM().pemString + "\n" + root.serializeAsPEM().pemString
				status = "valid"
				return try response(orderValue())
			case "/certificate/1":
				#expect(payload.isEmpty)
				return response(bytes: Array(chain.utf8), status: 200)
			default: throw ManagedHTTPSError.invalidResponse
			}
		} catch let error as ManagedHTTPSError {
			throw error
		} catch {
			Issue.record(error)
			throw .invalidResponse
		}
	}

	private func orderValue() -> ACMEWire.Order {
		.init(
			status: status,
			identifiers: [.init(type: "dns", value: name)],
			authorizations: [baseURL + "/auth/1"],
			finalize: baseURL + "/finalize/1",
			certificate: status == "valid" ? baseURL + "/certificate/1" : nil
		)
	}

	private func response(
		_ value: some JSONSerializable,
		status: Int = 200,
		location: String? = nil,
		retry: String? = nil
	) throws(any Error) -> CertificateHTTP.Response {
		try response(bytes: ACMECoding.encode(value), status: status, location: location, retry: retry)
	}

	private func response(
		bytes: [UInt8],
		status: Int,
		location: String? = nil,
		retry: String? = nil
	) -> CertificateHTTP.Response {
		generation += 1
		let nonce = "nonce-\(generation)"
		availableNonces.insert(nonce)
		var headers = HTTPHeaders([("Replay-Nonce", nonce)])
		if let location { headers.add(name: "Location", value: baseURL + location) }
		if let retry { headers.add(name: "Retry-After", value: retry) }
		return .init(status: status, headers: headers, body: ByteBuffer(bytes: bytes))
	}

	static func unbase64(_ value: String) throws(any Error) -> [UInt8] {
		var text = String(value.map { $0 == "-" ? Character("+") : $0 == "_" ? Character("/") : $0 })
		text += String(repeating: "=", count: (4 - text.count % 4) % 4)
		return try Array(#require(Data(base64Encoded: text)))
	}

	@JSONSerializable @JSONDeserializable
	struct Protected {
		let alg: String
		let nonce: String
		let url: String
		let kid: String?
		let jwk: ACMEWire.JWK?
	}
}
