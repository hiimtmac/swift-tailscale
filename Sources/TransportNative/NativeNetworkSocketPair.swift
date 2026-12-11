// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Owns both ends for the reference's raw-message socket-pair tests.
struct NativeNetworkSocketPair: ~Copyable {
	let first: NativeNetworkSocket
	let second: NativeNetworkSocket

	init() throws(NetworkMonitorError) {
		var one: Int32 = -1
		var two: Int32 = -1
		// The native boundary closes partial acquisitions on failure and
		// transfers both descriptors on success.
		// Approved OS boundary: TransportNative.docc/HostNetworkMonitoring.md.
		let status = NativeNetworkSystem.pair(&one, &two)
		guard status >= 0 else { throw .systemCall(operation: .open, code: -status) }
		first = NativeNetworkSocket(owning: one)
		second = NativeNetworkSocket(owning: two)
	}
}
