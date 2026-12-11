// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum NetworkMonitorError: Error, Equatable, Sendable {
	package enum Operation: Sendable { case open, send, receive, dump }
	case malformedMessage
	case systemCall(operation: Operation, code: Int32)
	case interruptedDump
	case snapshotOverflow
	case unsupportedPlatform
	case cancelled
	case clockFailure
}

extension NetworkMonitorError {
	/// Lost or inconsistent netlink input that a fresh dump repairs: an interrupted
	/// dump, a kernel overrun, or ENOBUFS (105) from an overflowing receive queue.
	var invalidatesNetlinkState: Bool {
		switch self {
		case .interruptedDump, .systemCall(operation: .receive, code: 105): true
		default: false
		}
	}
}
