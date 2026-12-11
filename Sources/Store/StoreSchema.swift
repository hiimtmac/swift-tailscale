// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Caller-defined layout of the database; include every table in checkConsistent(). Concrete fields retain copy-on-write value semantics.
@usableFromInline
package protocol StoreSchema: Sendable {
	init()

	func checkConsistent() throws(StoreError)
}
