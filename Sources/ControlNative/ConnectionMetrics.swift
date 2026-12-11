// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
package import Metrics

/// Standard instruments shared by the two native connection owners. The caller
/// supplies the backend; no library code bootstraps process-global telemetry.
/// Names are fixed at the call sites, with no peer, key or request dimensions.
package struct ConnectionMetrics: Sendable {
	package let attempts: Counter
	package let ready: Counter
	package let failures: Counter
	package let exhausted: Counter
	package let setup: Metrics::Timer

	package init(
		component: String,
		factory: any MetricsFactory
	) {
		let prefix = "swift_tailscale.\(component).connection"
		attempts = Counter(label: "\(prefix).attempts", factory: factory)
		ready = Counter(label: "\(prefix).ready", factory: factory)
		failures = Counter(label: "\(prefix).failures", factory: factory)
		exhausted = Counter(label: "\(prefix).exhausted", factory: factory)
		setup = Metrics::Timer(label: "\(prefix).setup", factory: factory)
	}
}
