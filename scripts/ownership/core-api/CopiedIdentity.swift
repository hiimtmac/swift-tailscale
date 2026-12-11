// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: Copyable

import Tailscale

struct Application {
	func copy(_ identity: borrowing NodeIdentity) -> [NodeIdentity] {
		[identity]
	}
}
