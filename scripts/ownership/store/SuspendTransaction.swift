// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: async.*synchronous|asynchronous.*synchronous

import Store

func suspend(_ store: KVStore<ProbeSchema, ContinuousClock>) async throws(StoreError) {
	try await store.transaction(owner: "owner") { transaction async throws(StoreError) in
		await Task.yield()
		try transaction.commit()
	}
}
