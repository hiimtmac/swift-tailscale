// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: requires that .* conform to .Copyable
func requiresCopy<T: Copyable>(_ value: T) {}

func copyState(_ state: consuming HKDFBlake2s256) {
	requiresCopy(state)
}
