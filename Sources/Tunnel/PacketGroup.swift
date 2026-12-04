// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

/// Receive-batch positions grouped by the authenticated session routing label.
/// Grouping itself does not authenticate the packets.
struct PacketGroup: ~Copyable {
	let id: SessionID
	var positions = UniqueArray<Int>()
	/// Positions of transport data, recorded while grouping so the transport
	/// pass needs no second message parse.
	var transport = UniqueArray<Int>()
}
