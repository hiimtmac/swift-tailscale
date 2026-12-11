// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: consumed more than once

import Tailscale

struct Application {
	func reuse(_ identity: consuming NodeIdentity) throws(NodeError) {
		_ = try TailscaleNode(identity: identity)
		_ = try TailscaleNode(identity: identity)
	}
}
