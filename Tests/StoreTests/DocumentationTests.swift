// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Runnable Rustdoc examples at the selected b44db0da snapshot.
// Swift assertions strengthen the two compile-only schema examples.

import Testing

@testable import Store

enum DocFoo: SingletonDescriptor {
	typealias Value = UInt64
	static let owner = "owner"
}
enum DocNodes: TableDescriptor {
	typealias Key = UInt32
	typealias Value = String
	static let owner = "owner"
}
struct DocNode: Sendable {
	var a: UInt32
	var b: String
}
protocol DocEdge: Sendable {}
struct DocEdgeValue: DocEdge {}
final class DocGid: Sendable {}
enum GraphID: SingletonDescriptor {
	typealias Value = DocGid
	static let owner = "foo"
}
enum GraphNodes: TableDescriptor {
	typealias Key = String
	typealias Value = DocNode
	static let owner = "bar"
}
enum GraphEdges: TableDescriptor {
	typealias Key = UInt32
	typealias Value = any DocEdge
	static let owner = "baz"
}
enum IndexedNodes: TableDescriptor {
	typealias Key = String
	typealias Value = DocNode
	static let owner = "foo"
}
enum NodeA: IndexDescriptor {
	typealias Base = IndexedNodes
	static let name = "a"

	static func keys(for value: DocNode) -> [UInt32] {
		[value.a]
	}
}
enum NodeB: IndexDescriptor {
	typealias Base = IndexedNodes
	static let name = "b"
	static let assertsUnique = true

	static func keys(for value: DocNode) -> [String] {
		[value.b]
	}
}
enum NodeC: IndexDescriptor {
	typealias Base = IndexedNodes
	static let name = "c"

	static func keys(for value: DocNode) -> [String] {
		["\(value.a)-\(value.b)"]
	}
}

@Suite("ts_kv_store::rustdoc")
struct DocumentationTests {
	@Test("lib.rs:7")
	func basicExample() throws {
		var store = StoreDatabase()
		try store.insert(DocFoo.self, owner: "owner", value: 42)
		for (key, value): (UInt32, String) in [(4, "a"), (0, "b"), (10, "c"), (400, "d")] {
			try store.insert(DocNodes.self, owner: "owner", key: key, value: value)
		}
		#expect(store.read.count(DocNodes.self) == 4)
		#expect(store.read.get(DocFoo.self) == 42)
		#expect(store.read.get(DocNodes.self, key: 4) == "a")
	}

	@Test("schema.rs:186")
	func heterogeneousSchema() throws {
		var store = StoreDatabase()
		try store.insert(GraphID.self, owner: "foo", value: DocGid())
		try store.insert(GraphNodes.self, owner: "bar", key: "node", value: DocNode(a: 1, b: "node"))
		try store.insert(GraphEdges.self, owner: "baz", key: 1, value: DocEdgeValue())
		#expect(store.read.get(GraphID.self) != nil)
		#expect(store.read.get(GraphNodes.self, key: "node")?.a == 1)
		#expect(store.read.get(GraphEdges.self, key: 1) is DocEdgeValue)
	}

	@Test("schema.rs:213")
	func indexSchema() throws {
		var store = StoreDatabase()
		try store.insert(
			IndexedNodes.self,
			owner: "foo",
			key: "node",
			value: DocNode(a: 42, b: "hello")
		)
		#expect(try store.read.get(NodeA.self, key: 42)?.key == "node")
		#expect(try store.read.get(NodeB.self, key: "hello")?.key == "node")
		#expect(try store.read.get(NodeC.self, key: "42-hello")?.key == "node")
	}
}
