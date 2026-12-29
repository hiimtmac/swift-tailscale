// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CBOR
import CryptoPrimitives

// Go v1.106.3 `tka/state.go`.

/// The keys and disablement values in force after a given update.
package struct LockState: Sendable, Equatable {
	private static let disablementLength = 32

	package var lastHash: AUMHash?
	package var disablementValues: [[UInt8]?]?
	package var keys: [LockKey]?
	/// Random identifiers fixed for the authority's lifetime.
	package var stateID1: UInt64
	package var stateID2: UInt64

	package init(
		lastHash: AUMHash? = nil,
		disablementValues: [[UInt8]?]? = nil,
		keys: [LockKey]? = nil,
		stateID1: UInt64 = 0,
		stateID2: UInt64 = 0
	) {
		self.lastHash = lastHash
		self.disablementValues = disablementValues
		self.keys = keys
		self.stateID1 = stateID1
		self.stateID2 = stateID2
	}

	init(_ value: CBORItem) throws(TailnetLockError) {
		let fields = try value.fields()
		if let bytes = try fields[1]?.byteString() {
			// Go copies into a fixed array: short input is zero-filled, long is cut.
			lastHash = AUMHash(bytes: (0..<32).map { $0 < bytes.count ? bytes[$0] : 0 })
		}
		if let values = try fields[2]?.elements() {
			var result: [[UInt8]?] = []
			for value in values { result.append(try value.byteString()) }
			disablementValues = result
		}
		if let values = try fields[3]?.elements() {
			var result: [LockKey] = []
			for value in values { result.append(try LockKey(value)) }
			keys = result
		}
		stateID1 = try fields[4]?.integer() ?? 0
		stateID2 = try fields[5]?.integer() ?? 0
	}

	func write(to writer: inout CBOREncoder) {
		var fields = CBORStructWriter()
		fields.field(1) { $0.byteString(lastHash?.bytes) }
		fields.field(2) { writer in
			guard let disablementValues else { return writer.null() }
			writer.array(count: disablementValues.count)
			for value in disablementValues { writer.byteString(value) }
		}
		fields.field(3) { writer in
			guard let keys else { return writer.null() }
			writer.array(count: keys.count)
			for key in keys { key.write(to: &writer) }
		}
		if stateID1 != 0 { fields.field(4) { $0.unsigned(stateID1) } }
		if stateID2 != 0 { fields.field(5) { $0.unsigned(stateID2) } }
		fields.write(to: &writer)
	}

	package func key(id: [UInt8]) throws(TailnetLockError) -> LockKey {
		for key in keys ?? [] where try key.id == id { return key }
		throw .unknownKey
	}

	private func index(of id: [UInt8]?) throws(TailnetLockError) -> Int {
		for (index, key) in (keys ?? []).enumerated() where try key.id == id ?? [] {
			return index
		}
		throw .unknownKey
	}

	/// Applies an update whose form and signatures were already verified.
	func applying(_ update: AUM) throws(TailnetLockError) -> LockState {
		if let lastHash {
			guard try update.parent == lastHash else { throw .parentMismatch }
		}
		var next = self
		switch update.kind {
		case .checkpoint:
			guard let state = update.state else { throw .invalidMessage("missing state") }
			guard state.stateID1 == stateID1, state.stateID2 == stateID2 else {
				throw .stateIDMismatch
			}
			next = state
		case .addKey:
			guard let key = update.key else { throw .invalidMessage("missing key") }
			let id = try key.id
			for existing in keys ?? [] where try existing.id == id { throw .duplicateKey }
			next.keys = (keys ?? []) + [key]
		case .updateKey:
			let index = try index(of: update.keyID)
			if let votes = update.votes { next.keys?[index].votes = votes }
			if let meta = update.meta { next.keys?[index].meta = meta }
			try next.keys?[index].validate()
		case .removeKey:
			// Look the key up first: optional chaining would skip a throwing argument.
			let index = try index(of: update.keyID)
			next.keys?.remove(at: index)
		default: break
		}
		next.lastHash = update.hash
		return next
	}

	func validateCheckpoint() throws(TailnetLockError) {
		guard lastHash == nil else { throw .invalidMessage("checkpoint state has a parent") }
		let values = disablementValues ?? []
		guard (1...32).contains(values.count) else {
			throw .invalidMessage("wrong number of disablement values")
		}
		guard values.allSatisfy({ $0?.count == Self.disablementLength }) else {
			throw .invalidMessage("wrong disablement value length")
		}
		guard Set(values).count == values.count else {
			throw .invalidMessage("duplicate disablement value")
		}
		let keys = keys ?? []
		guard (1...512).contains(keys.count) else { throw .invalidMessage("wrong number of keys") }
		var ids: Set<[UInt8]> = []
		for key in keys {
			try key.validate()
			guard ids.insert(try key.id).inserted else { throw .duplicateKey }
		}
	}

	/// Derives the public value stored for a disablement secret.
	package static func disablementValue(for secret: [UInt8]) -> [UInt8] {
		Argon2i.hash(
			password: secret,
			salt: Array("tailscale network-lock disablement salt".utf8),
			passes: 4,
			memoryKiB: 16 * 1024,
			lanes: 4,
			outputLength: disablementLength
		)
	}

	package func isValidDisablement(secret: [UInt8]) -> Bool {
		let derived = Self.disablementValue(for: secret)
		return (disablementValues ?? []).contains { value in
			guard let value, value.count == derived.count else { return false }
			// Compare every byte, so timing does not reveal a matching prefix.
			return zip(value, derived).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
		}
	}
}
