// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum CertificateDomain {
	package static func resolve(
		_ requested: String,
		configuration: DNSConfig?
	) throws(CertificateControlError) -> String {
		let name = requested.hasSuffix(".") ? String(requested.dropLast()) : requested
		guard validLooking(name), !name.contains("*") else { throw .invalidDomain }
		guard let configuration else { throw .noNetmap }
		guard configuration.magicDNS else { throw .magicDNSDisabled }
		guard !configuration.certDomains.isEmpty else { throw .httpsDisabled }
		guard configuration.certDomains.contains(name) else { throw .invalidDomain }
		return name
	}

	/// Go's preliminary path check; eligibility still requires an exact control name.
	static func validLooking(_ name: String) -> Bool {
		guard !name.isEmpty, !name.contains(".."), name.contains("."),
			!name.contains(where: { ":/\\\0".contains($0) })
		else { return false }
		if name.hasPrefix("*.") {
			let rest = name.dropFirst(2)
			return !rest.contains("*") && rest.contains(".")
		}
		return !name.contains("*")
	}
}
