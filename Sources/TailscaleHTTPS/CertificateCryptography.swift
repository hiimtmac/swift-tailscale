// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import PlatformFoundation
import SwiftASN1
import X509

enum CertificateCryptography {
	static func request(
		name: String,
		key: P256.Signing.PrivateKey
	) throws(ManagedHTTPSError) -> [UInt8] {
		do {
			let extensions = try Certificate.Extensions { SubjectAlternativeNames([.dnsName(name)]) }
			let request = try CertificateSigningRequest(
				version: .v1,
				subject: DistinguishedName { CommonName(name) },
				privateKey: .init(key),
				attributes: .init([.init(ExtensionRequest(extensions: extensions))]),
				signatureAlgorithm: .ecdsaWithSHA256
			)
			var serializer = DER.Serializer()
			try serializer.serialize(request)
			return serializer.serializedBytes
		} catch {
			throw .invalidCertificate
		}
	}

	static func renewalTime(
		notBefore: Date,
		notAfter: Date
	) throws(ManagedHTTPSError) -> Date {
		let lifetime = notAfter.timeIntervalSince(notBefore)
		guard lifetime >= 0 else { throw .invalidCertificate }
		return notBefore.addingTimeInterval(lifetime * 2 / 3)
	}
}
