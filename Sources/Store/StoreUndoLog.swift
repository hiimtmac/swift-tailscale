// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import BasicContainers

@usableFromInline
protocol StoreUndo<Schema> {
	associatedtype Schema: StoreSchema

	func apply(to snapshot: inout StoreSnapshot<Schema>)
}

// Small edits record exact before-images instead of retaining whole dictionaries.
// Sixteen inline records cover the four-edit control without promotion; see
// `Sources/Store/Store.docc/StoreTransactions.md` for the policy.
@usableFromInline
package struct StoreUndoLog<Schema: StoreSchema>: ~Copyable {
	@usableFromInline var inline: InlineArray<16, any StoreUndo<Schema>?>
	@usableFromInline var overflow: UniqueArray<any StoreUndo<Schema>>
	@usableFromInline var count: Int

	@inlinable
	init() {
		inline = .init(repeating: nil)
		overflow = UniqueArray<any StoreUndo<Schema>>()
		count = 0
	}

	@inlinable
	mutating func append(_ entry: any StoreUndo<Schema>) {
		if count < 16 { inline[count] = entry } else { overflow.append(entry) }
		count += 1
	}

	@inlinable
	mutating func rollback(_ snapshot: inout StoreSnapshot<Schema>) {
		while !overflow.isEmpty { overflow.removeLast().apply(to: &snapshot) }
		for offset in (0..<min(count, 16)).reversed() {
			inline[offset]!.apply(to: &snapshot)
			inline[offset] = nil
		}
		count = 0
	}
}
