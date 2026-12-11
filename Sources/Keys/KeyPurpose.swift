// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A type-level distinction between keys with different Tailscale purposes.
@usableFromInline
package protocol KeyPurpose: Sendable {
	static var publicPrefix: String { get }
	static var alternatePublicPrefix: String? { get }
}

extension KeyPurpose {
	@usableFromInline
	package static var alternatePublicPrefix: String? { nil }
}

/// Only these purposes have a private key on a Tailscale client.
package protocol PrivateKeyPurpose: KeyPurpose {
	static var privatePrefix: String { get }
}

/// Purposes that use X25519 key agreement. Network lock uses Ed25519 instead.
package protocol KeyAgreementPurpose: PrivateKeyPurpose {}

package enum Challenge: KeyPurpose {
	package static var publicPrefix: String { "chalpub" }
}
package enum DerpServer: KeyPurpose {
	package static var publicPrefix: String { "derp" }
}
@usableFromInline
package enum Disco: KeyAgreementPurpose {
	@usableFromInline
	package static var publicPrefix: String { "discokey" }
	package static var privatePrefix: String { "privkey" }
}
package enum Machine: KeyAgreementPurpose {
	package static var publicPrefix: String { "mkey" }
	package static var privatePrefix: String { "privkey" }
}
package enum NetworkLock: PrivateKeyPurpose {
	package static var publicPrefix: String { "nlpub" }
	package static var alternatePublicPrefix: String? { "tlpub" }
	package static var privatePrefix: String { "nlpriv" }
}
@usableFromInline
package enum Node: KeyAgreementPurpose {
	@usableFromInline
	package static var publicPrefix: String { "nodekey" }
	package static var privatePrefix: String { "privkey" }
}
