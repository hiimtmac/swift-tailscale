// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import PlatformFoundation

#if canImport(Security)
	// Toll-free CFData/CFDate bridging needs Foundation itself, whichever module
	// PlatformFoundation selects.
	import Foundation
	import Security
#endif
package import X509

/// The anchor an issued chain must reach before it is persisted or served.
package enum CertificateTrust: Sendable {
	/// swift-certificates roots: Linux system roots in production, a test CA in tests.
	case store(CertificateStore)
	#if canImport(Security)
		/// Apple's platform verifier. swift-certificates loads system roots only on
		/// Linux and directs Darwin to Security.framework, as Go's macOS verifier uses.
		case platform
	#endif
}

#if canImport(Security)
	extension CertificateTrust {
		/// Chain, system anchor, host name, validity at `now` and server-auth usage:
		/// the same checks as the Linux RFC 5280, server-identity and usage policies.
		/// Returns nil when trusted, otherwise the platform's reason.
		static func platformTrustFailure(
			_ chain: [[UInt8]],
			name: String,
			now: Date
		) -> String? {
			let certificates = chain.compactMap { SecCertificateCreateWithData(nil, Data($0) as CFData) }
			guard !certificates.isEmpty, certificates.count == chain.count else {
				return "Security could not decode \(chain.count - certificates.count) of \(chain.count) certificates"
			}
			var trust: SecTrust?
			// SAFETY: `trust` is a stack-local out-parameter written once by this call
			// and never retained. Apple managed-HTTPS trust exception; see docs/CODING.md.
			let created = unsafe SecTrustCreateWithCertificates(
				certificates as CFArray,
				SecPolicyCreateSSL(true, name as CFString),
				&trust
			)
			guard created == errSecSuccess, let trust else { return "SecTrustCreateWithCertificates: \(created)" }
			let dated = SecTrustSetVerifyDate(trust, now as CFDate)
			guard dated == errSecSuccess else { return "SecTrustSetVerifyDate: \(dated)" }
			var error: CFError?
			// SAFETY: `error` is a stack-local out-parameter written once by this call
			// and never retained. Apple managed-HTTPS trust exception; see docs/CODING.md.
			let trusted = unsafe SecTrustEvaluateWithError(trust, &error)
			if trusted { return nil }
			return error.map { "\($0)" } ?? "SecTrustEvaluateWithError failed without an error"
		}
	}
#endif
