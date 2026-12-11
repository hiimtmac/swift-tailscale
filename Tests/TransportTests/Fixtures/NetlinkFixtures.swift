// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Linux rtnetlink.h/if_link.h/if_addr.h ABI; hand-built fixed test values.
enum NetlinkFixtures {
	static let initial: [[UInt8]] = [
		// RTM_NEWLINK: ifindex 7, UP, Ethernet, name eth0, MTU 1500.
		[
			52, 0, 0, 0, 16, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0,
			0, 0, 1, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
			9, 0, 3, 0, 101, 116, 104, 48, 0, 0, 0, 0, 8, 0, 4, 0, 220, 5, 0, 0,
		],
		// RTM_NEWADDR: IPv4 10.1.2.3/24.
		[
			32, 0, 0, 0, 20, 0, 2, 0, 2, 0, 0, 0, 0, 0, 0, 0,
			2, 24, 0, 0, 7, 0, 0, 0, 8, 0, 1, 0, 10, 1, 2, 3,
		],
		// RTM_NEWROUTE: IPv4 default gateway 10.1.2.1, interface 7, metric 100.
		[
			52, 0, 0, 0, 24, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0,
			2, 0, 0, 0, 254, 3, 0, 1, 0, 0, 0, 0,
			8, 0, 4, 0, 7, 0, 0, 0, 8, 0, 5, 0, 10, 1, 2, 1, 8, 0, 6, 0, 100, 0, 0, 0,
		],
	]
	static let done: [UInt8] = [20, 0, 0, 0, 3, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
}
