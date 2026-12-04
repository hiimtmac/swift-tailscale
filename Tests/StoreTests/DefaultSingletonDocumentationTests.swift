// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Runnable default-singleton Rustdoc at 5dfd5a021c0df79f0337ccb3b8135fc19d9d7e8c.
import Testing

@testable import Store

private struct DefaultExampleSchema: StoreSchema {
	var count: UInt64 = 0
	var name = ""
	init() {}
	func checkConsistent() throws(StoreError) {}
}

private enum DocDefaultCount: DefaultSingletonDescriptor {
	static let owner = "foo"
	static var defaultValue: UInt64 { 0 }
	static var path: WritableKeyPath<DefaultExampleSchema, UInt64> { \.count }
}

private enum DocDefaultName: DefaultSingletonDescriptor {
	static let owner = "foo"
	static let includesNotificationValue = true
	static var defaultValue: String { "" }
	static var path: WritableKeyPath<DefaultExampleSchema, String> { \.name }
}

struct DefaultSingletonDocumentationTests {
	@Test("ts_kv_store::rustdoc::schema.rs:316")
	func defaultSchema() throws {
		var store = Store::StoreDatabase<DefaultExampleSchema>()
		#expect(store.read.get(DocDefaultCount.self) == 0)
		try store.insert(DocDefaultCount.self, owner: "foo", value: 42)
		#expect(store.read.get(DocDefaultCount.self) == 42)
		try store.delete(DocDefaultCount.self, owner: "foo")
		#expect(store.read.get(DocDefaultCount.self) == 0)
		#expect(store.read.get(DocDefaultName.self) == "")
		try store.insert(DocDefaultName.self, owner: "foo", value: "node")
		try store.delete(DocDefaultName.self, owner: "foo")
		#expect(store.read.get(DocDefaultName.self) == "")
	}
}
