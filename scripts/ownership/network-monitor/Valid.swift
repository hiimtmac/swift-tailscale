// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

func closeOnce(_ socket: consuming NativeNetworkSocket) {
	_ = socket.descriptor
}

func createAndTransfer() throws(NetworkMonitorError) {
	let socket = try NativeNetworkSocket()
	closeOnce(socket)
}
