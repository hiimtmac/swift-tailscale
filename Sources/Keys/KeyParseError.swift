// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Errors never retain or echo input that could contain a private key.
package enum KeyParseError: Error, Equatable {
	case badPrefix
	case wrongLength
	case invalidFormat
	case invalidKeyMaterial
}
