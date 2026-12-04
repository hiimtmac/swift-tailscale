// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// D16: Go net/tlsdial TestSetConfigExpectedCertHash's checks and crypto/x509
// TestMatchHostnames rows, at tailscale.com v1.104.7.
import Crypto
import NIOSSL
import Testing

@testable import TransportNative

@Suite("Pinned DERP certificates (D16)")
struct PinnedCertificateTests {
	static func fixture() throws -> NIOSSLCertificate {
		try NIOSSLCertificate(bytes: Array(LatencyTLSFixtures.certificate.utf8), format: .pem)
	}

	static func pin(_ certificate: NIOSSLCertificate) throws -> String {
		try PinnedCertificate.hex(SHA256.hash(data: certificate.toDERBytes()))
	}

	/// 2030-01-01, inside the fixture's validity period (2026-10-10 to 2036-10-07).
	static let now: Int64 = 1_893_456_000

	@Test("The certificate whose lowercase SHA-256 hex equals the pin, valid for the hostname, is accepted")
	func accepted() throws {
		let certificate = try Self.fixture()
		let pin = try Self.pin(certificate)
		#expect(pin.count == 64 && pin == pin.lowercased())
		#expect(PinnedCertificate.verify([certificate], sha256Hex: pin, hostname: "localhost", now: Self.now))
		#expect(PinnedCertificate.verify([certificate], sha256Hex: pin, hostname: "LOCALHOST.", now: Self.now))
		// Go skips the name check only without a server name.
		#expect(PinnedCertificate.verify([certificate], sha256Hex: pin, hostname: "", now: Self.now))
	}

	@Test("A different, uppercase, trimmed or Rust-length pin is rejected")
	func wrongPin() throws {
		let certificate = try Self.fixture()
		let pin = try Self.pin(certificate)
		for wrong in [String(repeating: "0", count: 64), pin.uppercased(), " " + pin, pin + pin, ""] {
			#expect(!PinnedCertificate.verify([certificate], sha256Hex: wrong, hostname: "localhost", now: Self.now))
		}
	}

	@Test("The pinned certificate must match the hostname and be within its validity period")
	func nameAndDates() throws {
		let certificate = try Self.fixture()
		let pin = try Self.pin(certificate)
		#expect(!PinnedCertificate.verify([certificate], sha256Hex: pin, hostname: "relay.example", now: Self.now))
		#expect(!PinnedCertificate.verify([certificate], sha256Hex: pin, hostname: "127.0.0.1", now: Self.now))
		let notBefore = Int64(certificate.notValidBefore)
		let notAfter = Int64(certificate.notValidAfter)
		#expect(PinnedCertificate.verify([certificate], sha256Hex: pin, hostname: "localhost", now: notBefore))
		#expect(PinnedCertificate.verify([certificate], sha256Hex: pin, hostname: "localhost", now: notAfter))
		#expect(!PinnedCertificate.verify([certificate], sha256Hex: pin, hostname: "localhost", now: notBefore - 1))
		#expect(!PinnedCertificate.verify([certificate], sha256Hex: pin, hostname: "localhost", now: notAfter + 1))
	}

	@Test("Exactly one non-meta certificate: none, or a second one, is rejected")
	func certificateCount() throws {
		let certificate = try Self.fixture()
		let other = try NIOSSLCertificate(bytes: Array(LatencyTLSFixtures.ca.utf8), format: .pem)
		let pin = try Self.pin(certificate)
		#expect(!PinnedCertificate.verify([], sha256Hex: pin, hostname: "localhost", now: Self.now))
		#expect(!PinnedCertificate.verify([certificate, other], sha256Hex: pin, hostname: "localhost", now: Self.now))
		#expect(
			!PinnedCertificate.verify([certificate, certificate], sha256Hex: pin, hostname: "localhost", now: Self.now)
		)
	}

	@Test(
		"Go's matchHostnames: a leading * matches one label; case and a trailing host dot are ignored",
		arguments: [
			("a.b.c", "a.b.c", true),
			("a.b.c", "b.b.c", false),
			("a.b.c", "a.b.c.", true),
			("a.b.c", "a.b", false),
			("a.b", "a.b.c", false),
			("*.b.c", "a.b.c", true),
			("*.b.c", "b.c", false),
			("*.b.c", "a.a.b.c", false),
			("a.*.c", "a.b.c", false),
			("*.example.com", "FOO.example.com", true),
			("", "a.b", false),
			("a.b", "", false),
		]
	)
	func hostnames(pattern: String, host: String, matches: Bool) {
		#expect(PinnedCertificate.matchHostnames(pattern, host) == matches)
	}
}
