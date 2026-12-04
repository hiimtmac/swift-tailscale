// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Keep module visibility: Swift 6.4.1 crashes emitting the metadata for a private
// nested Entry inside UniqueArray; see the IPInterface article's toolchain notes.
struct RawPacketEntry {
	var offset = 0
	var count = 0
	var padding = false
}
