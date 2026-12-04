// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

enum Quiet: SingletonDescriptor {
	typealias Value = UInt64
	static let owner = "owner"
}
enum NotifiedShared: SingletonDescriptor {
	typealias Value = SharedText
	static let owner = "owner"
	static let includesNotificationValue = true
}
enum Plain: TableDescriptor {
	typealias Key = UInt32
	typealias Value = String
	static let owner = "owner"
}

extension StoreDatabase {
	func notifications(_ subscription: Subscription) -> [StoreNotification] {
		pendingNotifications.flatMap { $0[subscription] ?? [] }
	}
}

extension StoreDatabase {
	mutating func seedItems(_ keys: [UInt32]) throws(StoreError) {
		try transaction(owner: "owner") { txn throws(StoreError) in
			for key in keys { try txn.insert(NotifiedItems.self, key: key, value: "v\(key)") }
			try txn.commit()
		}
	}
}

extension StoreNotification {
	func itemEvent() -> TableEvent<UInt32, String>? {
		guard let event = table(NotifiedItems.self) else { return nil }
		switch event {
		case .tableUpsert(let keys): return .tableUpsert(keys.sorted())
		case .tableRemove(let keys): return .tableRemove(keys.sorted())
		default: return event
		}
	}
}

extension StoreNotification {
	func countEvent() -> SingletonEvent<UInt64>? {
		singleton(NotifiedCount.self)
	}
}

extension StoreNotification {
	func quietEvent() -> SingletonEvent<UInt64>? {
		singleton(Quiet.self)
	}
}
