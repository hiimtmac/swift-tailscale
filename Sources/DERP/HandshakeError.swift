// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// No key material, plaintext or backend diagnostics escape this boundary.
package enum HandshakeError: Error, Equatable {
	case invalidState
	case invalidGreeting
	case invalidServerInfo
	case unexpectedEOF
	case framing(FrameError)
	case encryptionFailed
	case authenticationFailed
	case invalidJSON
}
