// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: requires that 'NativeNetworkSocket' conform to 'Copyable'
func requiresCopy<T: Copyable>(_ value: T) {}

func duplicate(_ socket: borrowing NativeNetworkSocket) {
	requiresCopy(socket)
}
