// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

struct UserRow: Equatable, Sendable {
	var name: String
	var age: UInt32 = 0
}
enum Users: TableDescriptor {
	typealias Key = UInt32
	typealias Value = UserRow
	static let owner = "owner"
}
enum UserName: SingleKeyIndexDescriptor {
	typealias Base = Users
	typealias Key = String
	static let name = "Users by name"

	static func key(for value: UserRow) -> String {
		value.name
	}
}
struct Person: Equatable, Sendable {
	var email: String
	var username: [UInt8]
}
enum People: TableDescriptor {
	typealias Key = UInt32
	typealias Value = Person
	static let owner = "owner"
}
enum PersonEmail: IndexDescriptor {
	typealias Base = People
	typealias Key = String
	static let name = "People by email"

	static func keys(for value: Person) -> [String] {
		[value.email]
	}
}
enum PersonUsername: IndexDescriptor {
	typealias Base = People
	typealias Key = [UInt8]
	static let name = "People by username"

	static func keys(for value: Person) -> [[UInt8]] {
		[value.username]
	}
}
struct PoisonRow: Equatable, Sendable {
	var name: String
	var email: String
}
enum PoisonUsers: TableDescriptor {
	typealias Key = UInt32
	typealias Value = PoisonRow
	static let owner = "owner"
}
enum PoisonName: IndexDescriptor {
	typealias Base = PoisonUsers
	typealias Key = String
	static let name = "Users by name"

	static func keys(for value: PoisonRow) -> [String] {
		[value.name]
	}
}
enum PoisonEmail: IndexDescriptor {
	typealias Base = PoisonUsers
	typealias Key = String
	static let name = "Users by email"

	static func keys(for value: PoisonRow) -> [String] {
		[value.email]
	}
}
enum AssertingUsers: TableDescriptor {
	typealias Key = UInt32
	typealias Value = PoisonRow
	static let owner = "owner"
}
enum AssertingName: SingleKeyIndexDescriptor {
	typealias Base = AssertingUsers
	typealias Key = String
	static let name = "AssertingUsers by name"
	static let assertsUnique = true

	static func key(for value: PoisonRow) -> String {
		value.name
	}
}
