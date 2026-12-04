// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Selects rollback work, without changing atomicity or snapshot semantics.
@usableFromInline
package enum StoreRollbackPolicy: Sendable {
	/// Small unsubscribed writes use exact before-images; larger edits promote to a snapshot.
	case adaptive
	/// Retain the original state immediately. Prefer for speculative or bulk transactions.
	case snapshot
}
