// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Failures in the bounded managed-certificate control operation.
package enum CertificateControlError: Error, Sendable, Equatable {
	case noNetmap, magicDNSDisabled, httpsDisabled, invalidDomain, unavailable, cancelled
	/// The node stopped or failed; its certificate eligibility can no longer change.
	case stopped
	case request(RegistrationError)
}
