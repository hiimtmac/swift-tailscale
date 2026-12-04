// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Store
struct ProbeSchema: StoreSchema {
	var count: Int?
	var users = TableStorage<Users>()

	init() {}

	func checkConsistent() throws(StoreError) {
		try users.checkConsistent()
	}
}
enum Count: SingletonDescriptor {
	typealias Value = Int
	static let owner = "owner"
	static var path: WritableKeyPath<ProbeSchema, Int?> { \.count }
}
enum Users: TableDescriptor {
	typealias Key = Int
	typealias Value = String
	typealias Indexes = IndexStorage<Name>
	static let owner = "owner"
	static var path: WritableKeyPath<ProbeSchema, TableStorage<Self>> { \.users }
}
enum Name: IndexDescriptor {
	typealias Base = Users
	typealias Key = String
	static let name = "Users by name"
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }

	static func keys(for value: String) -> [String] {
		[value]
	}
}
