// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A single owner polls for complete snapshots; nil means no update. The
/// protocol accepts noncopyable OS resources without type erasure or boxing.
protocol NetworkSnapshotSource: ~Copyable {
	mutating func poll() throws(NetworkMonitorError) -> NetworkState?

	/// Input the change signal cannot announce is outstanding: a dump reply, or
	/// datagrams left behind by a poll's read bound. A readiness-driven monitor
	/// keeps polling on its interval until this is false.
	var needsPolling: Bool { get }
}

extension NetworkSnapshotSource where Self: ~Copyable {
	var needsPolling: Bool { false }
}
