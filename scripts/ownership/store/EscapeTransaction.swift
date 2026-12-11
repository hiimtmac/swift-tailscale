// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: Copyable|cannot be consumed|inout|Sendable

import Store

func escape(_ store: KVStore<ProbeSchema, ContinuousClock>) async throws(StoreError) -> StoreTransaction<ProbeSchema> {
	try await store.transaction(owner: "owner") { transaction throws(StoreError) in
		transaction
	}
}
