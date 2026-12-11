// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import PlatformFoundation

/// Control's rate limiting on `/machine/` requests: a 429, or a 503 carrying a
/// nonempty `Retry-After` header, asks the client to wait that long instead of applying
/// its failure backoff. Reference difference CL3, described in the ControlNative
/// ReconnectLifecycle article; Rust has no rate-limit handling.
package enum ControlRetryAfter {
	/// The longest wait honoured, as Go's `maxRetryWindow`.
	package static let maximum = Duration.seconds(300)

	package static func isRateLimited(
		status: Int,
		retryAfter: String?
	) -> Bool {
		// Go reads the header with Get, so a present but empty one counts as absent.
		status == 429 || status == 503 && retryAfter.map { !$0.isEmpty } ?? false
	}

	/// The requested delay: integer seconds or an HTTP date. A missing, past or
	/// over-an-hour value becomes 5 s plus up to 5 s of `jitter` (uniform `0..<1`),
	/// and the result is capped at ``maximum``.
	package static func delay(
		retryAfter: String?,
		now: Date,
		jitter: Double
	) -> Duration {
		var delay: Duration?
		if let text = retryAfter {
			if let seconds = Int(text) {
				delay = .seconds(seconds)
			} else if let date = try? Date(text, strategy: Date.HTTPFormatStyle()) {
				delay = .milliseconds(Int64((date.timeIntervalSince(now) * 1_000).rounded(.down)))
			}
		}
		if delay.map({ $0 <= .zero || $0 > .seconds(3_600) }) ?? true {
			delay = .seconds(5) + .seconds(5 * jitter)
		}
		return min(delay!, maximum)
	}
}
