// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The deadlines follow Go net/netcheck (NC2).
package struct DERPLatencyConfiguration: Sendable {
	package var completeThreshold: Int
	package var minimumDuration: Duration
	/// Go's httpsProbeTimeout: how long one region's servers may take to
	/// answer, measured from the start of the measurement.
	package var probeTimeout: Duration
	/// Go's ReportTimeout: the limit for the whole measurement.
	package var timeout: Duration
	package var https: HTTPSLatencyConfiguration

	package init(
		completeThreshold: Int = 3,
		minimumDuration: Duration = .milliseconds(250),
		probeTimeout: Duration = .seconds(5),
		timeout: Duration = .seconds(5),
		https: HTTPSLatencyConfiguration = .init()
	) {
		precondition(
			completeThreshold >= 0 && minimumDuration >= .zero && probeTimeout > .zero && timeout > .zero
		)
		self.completeThreshold = completeThreshold
		self.minimumDuration = minimumDuration
		self.probeTimeout = probeTimeout
		self.timeout = timeout
		self.https = https
	}
}
