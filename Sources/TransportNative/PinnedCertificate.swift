// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// D16: Go's net/tlsdial SetConfigExpectedCertHash at tailscale.com v1.104.7, with
// crypto/x509 Certificate.VerifyHostname's name matching (matchHostnames).
// tailscale-rs v0.7.1 skips servers with a `sha256-raw:` CertName instead.

import BART
import Control
import Crypto
package import NIOSSL

/// Verifies a DERP server whose certificate name is `sha256-raw:<hex>`, as Go's
/// derphttp client does in place of public-CA verification: the server presents
/// exactly one certificate besides any `derpkey` meta certificate, the lowercase
/// hex of that certificate's SHA-256 equals the pin text exactly, it is valid for
/// the dialed hostname and the current time is within its validity period.
package enum PinnedCertificate {
	/// Go's `derpconst.MetaCertCommonNamePrefix`: DERP servers may add a
	/// certificate carrying their key, which is not part of the pinned identity.
	static let metaCertificatePrefix = "derpkey"

	/// Go's VerifyConnection hook. `hostname` is the TLS server name; Go skips
	/// the name check only when it is empty. `now` is seconds since the epoch.
	package static func verify(
		_ chain: [NIOSSLCertificate],
		sha256Hex pin: String,
		hostname: String,
		now: Int64
	) -> Bool {
		var sawPinned = false
		for certificate in chain {
			let commonNames = certificate.subjectName.filter { $0.type == .commonName }
			if commonNames.first?.value.hasPrefix(metaCertificatePrefix) == true { continue }
			if sawPinned { return false }
			guard let der = try? certificate.toDERBytes(), hex(SHA256.hash(data: der)) == pin else { return false }
			if !hostname.isEmpty, !matches(certificate, hostname: hostname) { return false }
			guard now <= Int64(certificate.notValidAfter), now >= Int64(certificate.notValidBefore) else {
				return false
			}
			sawPinned = true
		}
		return sawPinned
	}

	/// Go's `Certificate.VerifyHostname`: an IP literal must equal an IP
	/// subject alternative name; a DNS name must match a DNS SAN, where a
	/// leading `*` label matches exactly one label. The common name is ignored.
	static func matches(_ certificate: NIOSSLCertificate, hostname: String) -> Bool {
		if let address = try? IPAddressText(hostname).address {
			return LatencyCertificateIdentity.matches(certificate, address: address)
		}
		return certificate._subjectAlternativeNames().contains { name in
			name.nameType == .dnsName && matchHostnames(String(decoding: name.contents, as: UTF8.self), hostname)
		}
	}

	/// Go's `matchHostnames`, with ASCII lowercasing and the host's trailing dot
	/// removed.
	static func matchHostnames(_ pattern: String, _ host: String) -> Bool {
		let pattern = pattern.lowercased()
		var host = host.lowercased()
		if host.hasSuffix(".") { host.removeLast() }
		guard !pattern.isEmpty, !host.isEmpty else { return false }
		let patternLabels = pattern.split(separator: ".", omittingEmptySubsequences: false)
		let hostLabels = host.split(separator: ".", omittingEmptySubsequences: false)
		guard patternLabels.count == hostLabels.count else { return false }
		for (index, label) in patternLabels.enumerated() where !(index == 0 && label == "*") {
			guard label == hostLabels[index] else { return false }
		}
		return true
	}

	/// Go's `%02x` of a digest.
	static func hex(_ digest: SHA256.Digest) -> String {
		let digits = Array("0123456789abcdef".utf8)
		var text: [UInt8] = []
		text.reserveCapacity(SHA256.byteCount * 2)
		for byte in digest {
			text.append(digits[Int(byte >> 4)])
			text.append(digits[Int(byte & 0x0f)])
		}
		return String(decoding: text, as: UTF8.self)
	}
}
