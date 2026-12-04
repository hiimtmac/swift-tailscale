// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

enum Counters: TableDescriptor {
	typealias Key = UInt32
	typealias Value = UInt64
	static let owner = "owner"
}
enum Label: SingletonDescriptor {
	typealias Value = UInt64
	static let owner = "owner"
}
enum Boxed: SingletonDescriptor {
	typealias Value = String
	static let owner = "owner"
}
final class SharedText: Sendable, Equatable {
	let value: String

	init(_ value: String) {
		self.value = value
	}

	static func == (
		lhs: SharedText,
		rhs: SharedText
	) -> Bool {
		lhs.value == rhs.value
	}
}
enum Shared: SingletonDescriptor {
	typealias Value = SharedText
	static let owner = "owner"
}
