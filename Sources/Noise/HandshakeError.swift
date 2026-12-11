// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum HandshakeError: Error, Equatable {
	case invalidPacketSize
	case invalidPSK
	case invalidPublicKey
	case authenticationFailed
	case encryptionFailed
	case alreadyFinished
	/// A hybrid peer's ML-KEM encapsulation key or ciphertext was unusable.
	case invalidKEM
}
