// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: conform.*TableDescriptor|conform.*SingletonDescriptor|no exact matches

// ts_kv_store::index::test::index_table_used_directly_supports_with_mut
// Rejected by design: only base tables may be mutated.
import Store

func corrupt(_ transaction: inout StoreTransaction<ProbeSchema>) throws(StoreError) {
	try transaction.insert(Name.self, key: "Alice", value: 2)
}
