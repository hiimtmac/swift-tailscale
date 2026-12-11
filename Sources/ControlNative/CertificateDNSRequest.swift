// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
// tailcfg.SetDNSRequest at Tailscale v1.104.2 (e26db7a5).
import Keys
import Serialization
import SerializationJSON

struct CertificateDNSRequest: JSONSerializable {
	/// Tailscale's hosted control plane held set-dns for more than 30 s while it
	/// published the ACME record (2026-11-05). Go sets no per-request deadline and
	/// bounds certificate refresh with a two-minute context (feature/acme/refresh.go).
	static let timeout: Duration = .seconds(120)

	let nodeKey: NodePublicKey
	let name: String
	let value: String

	func serialize(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable
	) throws(SerializationError) {
		try encoder.serializeDictionary { object throws(SerializationError) in
			try object.serialize(key: "Version", value: CapabilityVersion.current.rawValue)
			try object.serialize(key: "NodeKey", value: nodeKey.description)
			try object.serialize(key: "Name", value: "_acme-challenge." + name)
			try object.serialize(key: "Type", value: "TXT")
			try object.serialize(key: "Value", value: value)
		}
	}
}
