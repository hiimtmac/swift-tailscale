// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: requires that .* conform to .Copyable
func requiresCopy<T: Copyable>(_ value: T) {}

func copyCipher(_ cipher: consuming ChaCha20Poly1305) {
	requiresCopy(cipher)
}
