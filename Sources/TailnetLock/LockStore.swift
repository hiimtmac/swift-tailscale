// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CBOR
package import Keys

/// This node's copy of the tailnet's lock: its authority, if the tailnet is
/// locked, and when each update arrived. One value, so a caller saves and
/// publishes a change as a whole.
package struct LockStore: Sendable {
	/// What the stored form may hold, far above any real chain. Reading and writing
	/// share these, so a store that was saved can be opened again.
	package struct Limits: Sendable {
		package var updates = 131_072
		package var bytes = 64 << 20

		package init() {}
	}

	private static let version: UInt64 = 1
	/// Go keeps two weeks of updates.
	private static let minimumAge: Int64 = 14 * 24 * 60 * 60

	package private(set) var authority: Authority?
	/// Counts changes, so an owner saves only when there is something new.
	package private(set) var revision = 0
	/// Unix seconds at which each update was stored.
	private var arrivals: [AUMHash: Int64] = [:]

	package init() {}

	/// Reads what ``serialized(for:limits:)`` wrote. Its updates were verified before. A
	/// store that another login wrote is empty: that lock may be another tailnet's.
	package init(
		serialized: Span<UInt8>,
		for login: NetworkLockPublicKey,
		limits: Limits = Limits()
	) throws(TailnetLockError) {
		guard serialized.count <= limits.bytes else { throw .storeTooLarge }
		let item: CBORItem
		do {
			item = try CBORItem(
				decoding: serialized,
				options: CBORDecodingOptions(
					maximumNesting: 4,
					// Also the length of an entry, which is always a pair.
					maximumArrayElements: max(limits.updates, 2),
					maximumMapPairs: 16,
					allowsTags: false,
					allowsIndefiniteLengths: false
				)
			)
		} catch {
			throw .encoding(error)
		}
		let fields = try item.fields()
		guard let version = fields[1], try version.integer(as: UInt64.self) == Self.version,
			let oldest = try fields[2]?.byteString(), let ancestor = AUMHash(bytes: oldest)
		else { throw .invalidField }
		// Damaged metadata must not look like another login, whose lock is ignored.
		guard case .bytes(let owner)? = fields[4], owner.count == 32 else { throw .invalidField }
		guard owner == Self.bytes(of: login) else { return }
		var updates: [AUM] = []
		for entry in try fields[3]?.elements() ?? [] {
			let entry = try entry.elements() ?? []
			guard entry.count == 2, let bytes = try entry[1].byteString() else { throw .invalidField }
			let update = try AUM(serialized: bytes.span)
			arrivals[update.hash] = Int64(clamping: try entry[0].integer(as: UInt64.self))
			updates.append(update)
		}
		authority = try Authority(updates: updates, lastAncestor: ancestor)
	}

	private static func bytes(of login: NetworkLockPublicKey) -> [UInt8] {
		let bytes = login.copyBytes()
		return (0..<32).map { bytes[$0] }
	}

	/// The stored form, or nil when the tailnet is not locked. The network-lock key
	/// identifies the login: a new node key keeps it, and logging out replaces it.
	/// Throws when the result would be too large to read back.
	package func serialized(
		for login: NetworkLockPublicKey,
		limits: Limits = Limits()
	) throws(TailnetLockError) -> [UInt8]? {
		guard let authority else { return nil }
		guard authority.updates.count <= limits.updates else { throw .storeTooLarge }
		var fields = CBORStructWriter()
		fields.field(1) { $0.unsigned(Self.version) }
		fields.field(2) { $0.byteString(authority.oldestAncestor.bytes) }
		fields.field(3) { writer in
			writer.array(count: authority.updates.count)
			for (hash, update) in authority.updates.sorted(by: { $0.key < $1.key }) {
				writer.array(count: 2)
				writer.unsigned(UInt64(clamping: arrivals[hash] ?? 0))
				writer.byteString(update.serialized())
			}
		}
		fields.field(4) { $0.byteString(Self.bytes(of: login)) }
		var writer = CBOREncoder()
		fields.write(to: &writer)
		guard writer.bytes.count <= limits.bytes else { throw .storeTooLarge }
		return writer.bytes
	}

	mutating func bootstrap(
		_ genesis: AUM,
		now: Int64
	) throws(TailnetLockError) {
		authority = try Authority(bootstrap: genesis)
		arrivals = [genesis.hash: now]
		revision += 1
	}

	mutating func inform(
		_ updates: [AUM],
		now: Int64
	) throws(TailnetLockError) {
		guard var next = authority else { throw .missingUpdate }
		try next.inform(updates)
		authority = next
		for hash in next.updates.keys where arrivals[hash] == nil { arrivals[hash] = now }
		revision += 1
	}

	/// Unlocks the tailnet for this node. False when the secret is wrong.
	mutating func disable(secret: [UInt8]) -> Bool {
		guard let authority, authority.state.isValidDisablement(secret: secret) else { return false }
		self.authority = nil
		arrivals = [:]
		revision += 1
		return true
	}

	mutating func compact(now: Int64) throws(TailnetLockError) {
		guard var next = authority else { return }
		let young = arrivals.filter { $0.value > now - Self.minimumAge }.keys
		let discarded = try next.compact(young: Set(young))
		authority = next
		for hash in discarded { arrivals[hash] = nil }
		if !discarded.isEmpty { revision += 1 }
	}
}
