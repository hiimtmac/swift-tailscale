// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import PlatformFoundation
import SwiftASN1
@_spi(AdapterSupport) @testable import TailscaleHTTPS
import Testing
import X509

@Suite("tailscale.com/feature/acme certificate cryptography")
struct CertificateCryptographyTests {
	@Test("tailscale.com/tempfork/acme shared P-256 fixture and TestDNS01ChallengeRecord")
	func goThumbprint() throws(any Error) {
		let key = try P256.Signing.PrivateKey(pemRepresentation: GoACMEVectors.key)
		let jwk = ACMECoding.jwk(key)
		#expect(jwk.x == GoACMEVectors.x)
		#expect(jwk.y == GoACMEVectors.y)
		#expect(ACMECoding.thumbprint(key) == GoACMEVectors.thumbprint)
		#expect(
			ACMECoding.base64(SHA256.hash(data: Array(("xxx." + ACMECoding.thumbprint(key)).utf8)))
				== "8DERMexQ5VcdJ_prpPiA0mVdp7imgbCgjsG4SqqNMIo"
		)
	}

	@Test("embedded SCT timestamps set a fresh certificate's issuance time")
	func signedCertificateTimestamps() throws(any Error) {
		let key = P256.Signing.PrivateKey()
		let notBefore = Date(timeIntervalSince1970: 1_795_621_844)
		func leaf(_ extensions: [Certificate.Extension]) throws(any Error) -> Certificate {
			let name = try DistinguishedName { CommonName("node.ts.net") }
			return try Certificate(
				version: .v3,
				serialNumber: .init(1),
				publicKey: .init(key.publicKey),
				notValidBefore: notBefore,
				notValidAfter: notBefore.addingTimeInterval(86400 * 90),
				issuer: name,
				subject: name,
				signatureAlgorithm: .ecdsaWithSHA256,
				extensions: Certificate.Extensions(extensions),
				issuerPrivateKey: .init(key)
			)
		}
		func sctExtension(_ list: [UInt8]) throws(any Error) -> Certificate.Extension {
			var serializer = DER.Serializer()
			try serializer.serialize(ASN1OctetString(contentBytes: list[...]))
			return .init(
				oid: [1, 3, 6, 1, 4, 1, 11129, 2, 4, 2],
				critical: false,
				value: serializer.serializedBytes[...]
			)
		}
		// One TLS-encoded SCT: version, log ID, millisecond timestamp, extensions,
		// hash/signature algorithms and an empty signature.
		func sct(milliseconds: UInt64) -> [UInt8] {
			let body: [UInt8] =
				[0] + Array(repeating: 7, count: 32)
				+ (0..<8).reversed().map { UInt8(truncatingIfNeeded: milliseconds >> ($0 * 8)) }
				+ [0, 0, 4, 3, 0, 0]
			return [UInt8(body.count >> 8), UInt8(body.count & 255)] + body
		}
		func list(_ entries: [[UInt8]]) -> [UInt8] {
			let body = entries.flatMap(\.self)
			return [UInt8(body.count >> 8), UInt8(body.count & 255)] + body
		}
		let first: UInt64 = 1_795_625_354_283  // 2026-11-25 16:49:14.283 UTC, the live certificate's
		let second: UInt64 = 1_795_625_354_298
		let logged = try leaf([sctExtension(list([sct(milliseconds: first), sct(milliseconds: second)]))])
		#expect(
			CertificateMaterial.signedCertificateTimestamps(logged).map(\.timeIntervalSince1970) == [
				1_795_625_354.283, 1_795_625_354.298,
			]
		)
		#expect(CertificateMaterial.issuanceTime(logged) == Date(timeIntervalSince1970: 1_795_625_356.298))
		let unlogged = try leaf([])
		#expect(CertificateMaterial.signedCertificateTimestamps(unlogged).isEmpty)
		#expect(CertificateMaterial.issuanceTime(unlogged) == notBefore)
		var truncated = list([sct(milliseconds: first)])
		truncated.removeLast()
		for malformed in [truncated, [0, 1], [], list([[0, 3, 0, 1, 2]])] {
			let certificate = try leaf([sctExtension(malformed)])
			#expect(CertificateMaterial.signedCertificateTimestamps(certificate).isEmpty)
			#expect(CertificateMaterial.issuanceTime(certificate) == notBefore)
		}
	}

	@Test("TestCertRequest/example-com")
	func request() throws(any Error) {
		let key = P256.Signing.PrivateKey()
		let der = try CertificateCryptography.request(name: "example.com", key: key)
		let request = try CertificateSigningRequest(derEncoded: der)
		#expect(try request.subject == (DistinguishedName { CommonName("example.com") }))
		#expect(request.publicKey == Certificate.PublicKey(key.publicKey))
		#expect(request.publicKey.isValidSignature(request.signature, for: request))
		let attribute = try #require(request.attributes[oid: .CSRAttributes.extensionRequest])
		#expect(
			try ExtensionRequest(attribute).extensions.subjectAlternativeNames
				== SubjectAlternativeNames([.dnsName("example.com")])
		)
	}

	@Test("TestShouldStartDomainRenewal", arguments: [(89.0, 90.0, true), (7.0, 10.0, true), (59.0, 90.0, false)])
	func renewal(
		age: Double,
		lifetime: Double,
		expected: Bool
	) throws(any Error) {
		let now = Date(timeIntervalSince1970: 1_685_714_838)
		let before = now.addingTimeInterval(-age * 86400)
		let after = before.addingTimeInterval(lifetime * 86400)
		let renewAt = try CertificateCryptography.renewalTime(notBefore: before, notAfter: after)
		#expect((now > renewAt) == expected)
	}

	@Test("renewal boundary and invalid validity")
	func renewalBoundary() throws(any Error) {
		let start = Date(timeIntervalSince1970: 0)
		#expect(
			try CertificateCryptography.renewalTime(notBefore: start, notAfter: start.addingTimeInterval(90))
				== start.addingTimeInterval(60)
		)
		#expect(throws: ManagedHTTPSError.invalidCertificate) {
			try CertificateCryptography.renewalTime(notBefore: start, notAfter: start.addingTimeInterval(-1))
		}
	}
}
