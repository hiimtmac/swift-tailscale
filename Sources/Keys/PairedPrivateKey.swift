// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package protocol PairedPrivateKey: ExportableKey, Equatable, ~Copyable {
	associatedtype Purpose: PrivateKeyPurpose
	var publicKey: PublicKey<Purpose> { get }

	init()
}
