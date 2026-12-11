// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Store

/// Diagnostic only: one concrete table/index, no subscriptions or schema dispatch.
/// It intentionally is not a substitute for Store's complete transaction contract.
struct StorePrototype: ~Copyable {
	struct Row: Sendable, Equatable {
		var secondary: Int
		var value: Int
	}

	struct Snapshot: Equatable {
		var rows: [Int: Row] = [:]
		var index: [Int: Int] = [:]
		var poisoned = false
	}

	enum Strategy: String, CaseIterable {
		case snapshot, undo
	}

	// Internal visibility avoids Swift 6.4.1 private-metadata linkage failure across files.
	// Journal storage remains private.
	enum Undo {
		case row(Int, Row?)
		case index(Int, Int?)
		case clear(Snapshot)
	}

	private(set) var read = Snapshot()
	private var journal = UniqueArray<Undo>()
	private var strategy = Strategy.snapshot
	private var committed = false
	private var finished = false
	private var failed = false

	mutating func transaction<R>(
		_ strategy: Strategy,
		_ body: (inout Self) throws(StoreError) -> R
	) throws(StoreError) -> R {
		self.strategy = strategy
		committed = false
		finished = false
		failed = false
		let previous = strategy == .snapshot ? read : nil
		let wasPoisoned = read.poisoned
		do {
			let result = try body(&self)
			if !committed { restore(previous, poisoned: wasPoisoned) }
			journal.removeLast(journal.count)
			return result
		} catch {
			restore(previous, poisoned: wasPoisoned)
			journal.removeLast(journal.count)
			throw error
		}
	}

	private mutating func restore(_ previous: Snapshot?, poisoned: Bool) {
		if let previous {
			read = previous
		} else {
			while let operation = journal.popLast() {
				switch operation {
				case .row(let key, let value): read.rows[key] = value
				case .index(let key, let value): read.index[key] = value
				case .clear(let snapshot): read = snapshot
				}
			}
			read.poisoned = poisoned
		}
	}

	mutating func insert(key: Int, value: Row) throws(StoreError) {
		guard !finished else { throw .transactionFailed }
		let old = read.rows.updateValue(value, forKey: key)
		if strategy == .undo { journal.append(.row(key, old)) }
		if let old {
			let previous = read.index.removeValue(forKey: old.secondary)
			if strategy == .undo { journal.append(.index(old.secondary, previous)) }
		}
		let previous = read.index.updateValue(key, forKey: value.secondary)
		if strategy == .undo { journal.append(.index(value.secondary, previous)) }
		if previous != nil { read.poisoned = true }
	}

	mutating func update(
		key: Int,
		_ body: (inout Row) throws(StoreError) -> Void
	) throws(StoreError) {
		guard !finished else { throw .transactionFailed }
		guard var row = read.rows[key] else { return }
		do {
			try body(&row)
		} catch {
			failed = true
			throw error
		}
		try insert(key: key, value: row)
	}

	mutating func remove(key: Int) throws(StoreError) {
		guard !finished else { throw .transactionFailed }
		guard let old = read.rows.removeValue(forKey: key) else { return }
		if strategy == .undo { journal.append(.row(key, old)) }
		let previous = read.index.removeValue(forKey: old.secondary)
		if strategy == .undo { journal.append(.index(old.secondary, previous)) }
	}

	mutating func clear() throws(StoreError) {
		guard !finished else { throw .transactionFailed }
		if strategy == .undo { journal.append(.clear(read)) }
		read = Snapshot()
	}

	mutating func commit() throws(StoreError) {
		guard !finished else { throw .transactionFailed }
		finished = true
		guard !failed else { throw .transactionFailed }
		guard !read.poisoned else { throw .nonUniqueIndexKey("prototype") }
		committed = true
	}

	mutating func rollback() throws(StoreError) {
		guard !finished else { throw .transactionFailed }
		finished = true
	}
}
