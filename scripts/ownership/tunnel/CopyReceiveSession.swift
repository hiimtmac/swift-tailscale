// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: requires that .* conform to .Copyable
import Tunnel
func needsCopy<T: Copyable>(_ value: T) {}
func invalid(_ value: consuming ReceiveSession<SuspendingClock>) { needsCopy(value) }
