// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Each endpoint owns one timestamp sequencer. Supplying wall time explicitly
/// makes rollback deterministic and keeps platform clock I/O out of this layer.
package struct TAI64NClock: ~Copyable, Sendable {
	private var last = TAI64N(seconds: 0, nanoseconds: 0)

	package init() {}

	package mutating func next(unixTime: Duration) -> TAI64N {
		last = TAI64N(unixTime: unixTime).clamped(after: last)
		return last
	}
}
