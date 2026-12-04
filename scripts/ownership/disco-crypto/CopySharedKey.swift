// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: conform to .Copyable
import Disco

func requiresCopy<T: Copyable>(_ value: T) {}

func copyKey(_ key: consuming SharedKey) {
	requiresCopy(key)
}
