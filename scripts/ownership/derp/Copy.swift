// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: requires that .* conform to .Copyable
import DERP

func needsCopy<T: Copyable>(_ value: T) {}

func invalid(_ state: consuming ClientHandshake) {
	needsCopy(state)
}
