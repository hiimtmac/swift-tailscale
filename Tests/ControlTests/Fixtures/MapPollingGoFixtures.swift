// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Source: tailscale.com v1.90.0 control/controlclient/map_test.go, TestDeltaDERPMap.
enum MapPollingGoFixtures {
	static let regions1 =
		#"{"1":{"RegionID":1,"Nodes":[{"Name":"derp1a","RegionID":1,"HostName":"derp1a.invalid","IPv4":"169.254.169.254","IPv6":"none"}]}}"#
	static let regions2 = regions1.replacing("169.254.169.254", with: "127.0.0.1")
}
