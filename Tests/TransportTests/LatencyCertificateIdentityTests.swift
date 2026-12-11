// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import NIOSSL
import Testing
@testable import TransportNative

@testable import Transport

@Suite("Certificate SAN decoding")
struct LatencyCertificateIdentityTests {
	@Test("Absent SAN and DNS SAN do not satisfy an IP identity")
	func noIP() throws {
		for pem in [LatencyIPTLSFixtures.ca, LatencyTLSFixtures.certificate] {
			let certificate = try NIOSSLCertificate(bytes: Array(pem.utf8), format: .pem)
			#expect(!LatencyCertificateIdentity.matches(certificate, address: .v4([127, 0, 0, 2])))
		}
	}

	@Test("Malformed SAN fails closed without throwing or trusting another name")
	func malformed() throws {
		let certificate = try NIOSSLCertificate(
			bytes: Array(LatencyIPTLSFixtures.certificate.utf8),
			format: .pem
		)
		var der = try certificate.toDERBytes()
		// Keep the outer certificate structurally valid while corrupting only
		// the encoded GeneralName inside the opaque extension OCTET STRING.
		let needle: [UInt8] = [0x87, 4, 127, 0, 0, 2]
		let offset = try #require(
			(0...(der.count - needle.count)).first {
				der[$0..<($0 + needle.count)].elementsEqual(needle)
			}
		)
		der[offset] = 0xa7  // IP names must use primitive, not constructed, encoding.
		let malformed = try NIOSSLCertificate(bytes: der, format: .der)
		#expect(!LatencyCertificateIdentity.matches(malformed, address: .v4([127, 0, 0, 2])))
	}
}
