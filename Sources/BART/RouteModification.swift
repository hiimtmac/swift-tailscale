// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The action following an optional in-place change to an existing route.
@usableFromInline
package enum RouteModification<Value: ~Copyable>: ~Copyable {
	case insert(Value)
	case remove
	case noop
}

extension RouteModification: Sendable where Value: Sendable & ~Copyable {}
