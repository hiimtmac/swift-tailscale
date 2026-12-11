// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import NIOSSL

/// NIOSSL's SNI field accepts DNS names only. For an IP identity the TLS
/// handler verifies the chain, then this exact SAN comparison runs before HTTP.
/// SAN access is a safe collection API on our exactly pinned NIOSSL version.
enum LatencyCertificateIdentity {
	static func matches(
		_ certificate: NIOSSLCertificate,
		address: IPAddress
	) -> Bool {
		certificate._subjectAlternativeNames().contains { name in
			guard name.nameType == .ipAddress, name.contents.count == address.byteCount else {
				return false
			}
			return (0..<address.byteCount).allSatisfy { name.contents[$0] == address[$0] }
		}
	}
}
