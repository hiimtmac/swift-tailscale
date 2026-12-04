// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
// tailcfg.SetDNSRequest at Tailscale v1.104.2 (e26db7a5).
import Keys
import NewCodable

struct CertificateDNSRequest: JSONEncodable {
	/// Tailscale's hosted control plane held set-dns for more than 30 s while it
	/// published the ACME record (2026-11-05). Go sets no per-request deadline and
	/// bounds certificate refresh with a two-minute context (feature/acme/refresh.go).
	static let timeout: Duration = .seconds(120)

	let nodeKey: NodePublicKey
	let name: String
	let value: String

	func encode(to encoder: inout JSONDirectEncoder) throws(CodingError.Encoding) {
		try encoder.encodeDictionary { object throws(CodingError.Encoding) in
			try object.encode(key: "Version", value: CapabilityVersion.current.rawValue)
			try object.encode(key: "NodeKey", value: nodeKey.description)
			try object.encode(key: "Name", value: "_acme-challenge." + name)
			try object.encode(key: "Type", value: "TXT")
			try object.encode(key: "Value", value: value)
		}
	}
}
