// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum CryptoError: Error, Equatable {
	case wire(WireError)
	case encryptionFailed
	case authenticationFailed
}
