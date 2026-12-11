// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package struct DropAllFilter: Filter, Sendable {
	package init() {}

	package func matchFor(
		_ packet: PacketInfo,
		caps: Span<String>
	) -> String? {
		nil
	}
}
