// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
package enum StoreError: Error, Equatable {
	case transactionFailed
	case nonUniqueIndexKey(String)
	case ownershipViolation
	case unknownSubscriber
	case missingNotifier
	case clockFailed
}
