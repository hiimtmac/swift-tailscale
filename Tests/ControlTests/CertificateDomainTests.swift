// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import Control
import Testing

@Suite("tailscale.com/feature/acme", .timeLimit(.minutes(1)))
struct CertificateDomainTests {
	@Test(
		"TestValidLookingCertDomain",
		arguments: [
			("foo.com", true), ("foo..com", false), ("foo/com.com", false),
			("NUL", false), ("", false), ("foo\\bar.com", false), ("foo\0bar.com", false),
			("*.foo.com", true), ("*.foo.bar.com", true), ("*foo.com", false),
			("*.com", false), ("*.", false), ("*.*.foo.com", false),
			("foo.*.bar.com", false), ("app.foo.com", true), ("*", false),
		]
	)
	func validLooking(
		input: String,
		expected: Bool
	) {
		#expect(CertificateDomain.validLooking(input) == expected)
	}

	@Test("TestResolveCertDomain: exact names and control configuration")
	func eligibility() throws(any Error) {
		var dns = DNSConfig()
		dns.magicDNS = true
		dns.certDomains = ["node.ts.net"]
		#expect(try CertificateDomain.resolve("node.ts.net", configuration: dns) == "node.ts.net")
		#expect(try CertificateDomain.resolve("node.ts.net.", configuration: dns) == "node.ts.net")
		for name in ["NODE.ts.net", "app.node.ts.net", "*.node.ts.net", "other.ts.net", "node.ts.net.."] {
			#expect(throws: CertificateControlError.self) {
				try CertificateDomain.resolve(name, configuration: dns)
			}
		}
		#expect(throws: CertificateControlError.noNetmap) {
			try CertificateDomain.resolve("node.ts.net", configuration: nil)
		}
		dns.magicDNS = false
		#expect(throws: CertificateControlError.magicDNSDisabled) {
			try CertificateDomain.resolve("node.ts.net", configuration: dns)
		}
		dns.magicDNS = true
		dns.certDomains = []
		#expect(throws: CertificateControlError.httpsDisabled) {
			try CertificateDomain.resolve("node.ts.net", configuration: dns)
		}
	}
}
