// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import _InteropSupport
import ArgumentParser

@main
enum NetstackDeviceInterop {
	static func main() async throws(InteropFailure) {
		let arguments = DeviceArguments.parseOrExit()
		try await InteropProbe.netstackDevice(tcp: arguments.tcp, applications: arguments.applications)
	}
}
