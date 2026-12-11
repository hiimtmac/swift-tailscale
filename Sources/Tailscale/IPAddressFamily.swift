// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Address selection for embedded name resolution. Unqualified lookups prefer
/// IPv4, falling back to IPv6 when the node has no IPv4 address.
public enum IPAddressFamily: Sendable, Equatable {
	case any
	case ipv4
	case ipv6

	func accepts(_ address: IPAddress) -> Bool {
		switch self {
		case .any: true
		case .ipv4: address.isIPv4
		case .ipv6: !address.isIPv4
		}
	}
}
