// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import SwiftASN1
import X509

/// RFC5280Policy builds and checks paths; the application selects TLS server
/// usage, including restrictions imposed by intermediate/root certificates.
struct ServerCertificateUsage: VerifierPolicy {
	var verifyingCriticalExtensions: [ASN1ObjectIdentifier] {
		[.X509ExtensionID.extendedKeyUsage, .X509ExtensionID.keyUsage]
	}

	func chainMeetsPolicyRequirements(chain: UnverifiedCertificateChain) -> PolicyEvaluationResult {
		do {
			for (index, certificate) in chain.enumerated() {
				if let usage = try certificate.extensions.extendedKeyUsage,
					!usage.contains(.serverAuth), !usage.contains(.any)
				{
					return .failsToMeetPolicy(reason: "Certificate does not permit TLS server authentication")
				}
				if let usage = try certificate.extensions.keyUsage {
					guard index == 0 ? usage.digitalSignature : usage.keyCertSign else {
						return .failsToMeetPolicy(reason: "Certificate key usage does not permit its TLS chain role")
					}
				}
			}
			return .meetsPolicy
		} catch {
			return .failsToMeetPolicy(reason: "Malformed certificate usage extension")
		}
	}
}
