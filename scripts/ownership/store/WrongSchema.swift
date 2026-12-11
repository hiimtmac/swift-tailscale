// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: equivalent|same-type|requires the types|no exact matches

import Store

struct OtherSchema: StoreSchema {
	init() {}

	func checkConsistent() throws(StoreError) {}
}

func mismatched(_ store: KVStore<OtherSchema, ContinuousClock>) async throws(StoreError) {
	try await store.transaction(owner: "owner") { transaction throws(StoreError) in
		try transaction.insert(Count.self, value: 42)
		try transaction.commit()
	}
}
