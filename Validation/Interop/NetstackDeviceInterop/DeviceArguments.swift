// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import ArgumentParser

struct DeviceArguments: ParsableCommand {
	static let configuration = CommandConfiguration(commandName: "NetstackDeviceInterop")

	@Flag(help: "Enable the bounded-buffer TCP echo listeners.") var tcp = false
	@Flag(help: "Enable the HTTP and throughput application listeners.") var applications = false
}
