// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Swift typed throws has one error type. A socket scope distinguishes setup or
/// teardown failure from the application's own error, preserving both if needed.
public enum SocketScopeError<BodyFailure: Error>: Error {
	case operation(NodeError)
	case body(BodyFailure)
	case bodyAndCleanup(body: BodyFailure, cleanup: NodeError)
}

extension SocketScopeError: Equatable where BodyFailure: Equatable {}
