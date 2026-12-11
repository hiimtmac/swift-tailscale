// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Store

func valid(_ store: KVStore<ProbeSchema, ContinuousClock>) async throws(StoreError) -> Int {
	try await store.transaction(owner: "owner") { txn throws(StoreError) in
		try txn.insert(Count.self, value: 42)
		let value = txn.read.get(Count.self)!
		try txn.commit()
		return value
	}
}
