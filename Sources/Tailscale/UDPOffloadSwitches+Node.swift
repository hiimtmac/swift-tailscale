// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import TunnelIO

extension UDPOffloadSwitches {
	/// Control's UDP offload switches from this node's own map entry (U6), as
	/// Go's `controlknobs.UpdateFromNodeAttributes` reads them: each is on
	/// exactly when its key is present. The TUN offload switches do not apply.
	init(node: Control::Node) {
		self.init(
			disablesReceiveAggregation: node.has(.disableUDPReceiveAggregation),
			disablesSegmentation: node.has(.disableUDPSegmentation),
			appendsSentinelTail: node.has(.neverSegmentEqualTail)
		)
	}
}
