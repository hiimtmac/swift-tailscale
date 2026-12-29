// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from Go v1.106.3 ipn/ipnlocal/tailnet-lock_test.go and tka/sync_test.go.
import Keys
import Synchronization
import Testing

@testable import TailnetLock

/// Signs updates with one trusted key.
final class LockSigner {
	let key = NetworkLockPrivateKey()

	var publicKey: [UInt8] { Self.bytes(key.publicKey) }

	static func bytes(_ key: NetworkLockPublicKey) -> [UInt8] {
		let bytes = key.copyBytes()
		return (0..<32).map { bytes[$0] }
	}

	func sign(_ update: AUM) throws -> AUM {
		var update = update
		let signature = try key.signature(for: update.signatureDigest.bytes)
		update.signatures = [AUM.Signature(keyID: publicKey, signature: signature)]
		return update
	}

	func genesis(secret: [UInt8] = [1, 2, 3]) throws -> AUM {
		let state = LockState(
			disablementValues: [LockState.disablementValue(for: secret)],
			keys: [LockKey(votes: 2, publicKey: publicKey)]
		)
		return try sign(AUM(kind: .checkpoint, state: state))
	}

	/// Appends signed updates; every fiftieth is a checkpoint, as Go's builder writes.
	func extend(
		_ authority: inout Authority,
		by count: Int,
		label: UInt8 = 0
	) throws {
		var state = authority.state
		var updates: [AUM] = []
		for index in 1...count {
			var checkpoint = state
			checkpoint.lastHash = nil
			let isCheckpoint = (authority.updates.count + index) % 50 == 0
			let update = try sign(
				AUM(
					kind: isCheckpoint ? .checkpoint : .noOp,
					previousHash: state.lastHash?.bytes,
					keyID: isCheckpoint ? nil : [label],
					state: isCheckpoint ? checkpoint : nil
				)
			)
			state = try state.applying(update)
			updates.append(update)
		}
		try authority.inform(updates)
	}

	func signature(
		for nodeKey: NodePublicKey,
		rotationKey: [UInt8]? = nil
	) throws -> [UInt8] {
		var signature = NodeKeySignature(
			kind: NodeKeySignature.Kind.direct,
			publicKey: NodeKeySignature.binary(nodeKey),
			keyID: publicKey,
			wrappingPublicKey: rotationKey
		)
		signature.signature = try key.signature(for: signature.signatureDigest.bytes)
		return signature.serialized()
	}
}

/// A control server that holds its own authority, as Go's fake does.
final class FakeControl: LockControl {
	struct State {
		var authority: Authority
		var genesis: AUM
		var secret: [UInt8] = []
		var requests: [String] = []
		var received = 0
		var failsSending = false
	}

	let state: Mutex<State>

	init(
		_ authority: Authority,
		genesis: AUM
	) {
		state = Mutex(State(authority: authority, genesis: genesis))
	}

	var head: AUMHash { state.withLock { $0.authority.head } }
	var requests: [String] { state.withLock { $0.requests } }

	func bootstrap(head: AUMHash?) async throws(LockSyncError) -> LockBootstrap {
		state.withLock { state in
			state.requests.append("bootstrap")
			return LockBootstrap(genesis: state.genesis.serialized(), disablementSecret: state.secret)
		}
	}

	func exchange(_ offer: LockOffer) async throws(LockSyncError) -> (offer: LockOffer, missing: [[UInt8]]) {
		do throws(TailnetLockError) {
			return try state.withLock { state throws(TailnetLockError) in
				state.requests.append("offer")
				return (state.authority.offer, try state.authority.missingUpdates(for: offer).map { $0.serialized() })
			}
		} catch {
			throw .invalid(error)
		}
	}

	func send(
		_ updates: [AUM],
		head: AUMHash
	) async throws(LockSyncError) -> AUMHash {
		try state.withLock { state throws(LockSyncError) in
			state.requests.append("send")
			if state.failsSending { throw .unavailable }
			state.received += updates.count
			do throws(TailnetLockError) {
				if !updates.isEmpty { try state.authority.inform(updates) }
			} catch {
				throw .invalid(error)
			}
			return state.authority.head
		}
	}
}

@Suite("Tailnet Lock synchronization")
struct LockSyncTests {
	private static let day: Int64 = 24 * 60 * 60

	@Test("TestTKAEnablementFlow: a locked tailnet bootstraps, then catches up")
	func enablement() async throws {
		let signer = LockSigner()
		let genesis = try signer.genesis()
		var remote = try Authority(bootstrap: genesis)
		try signer.extend(&remote, by: 3)
		let control = FakeControl(remote, genesis: genesis)
		var store = LockStore()
		try await store.synchronize(isLocked: false, head: nil, with: control, now: 0)
		#expect(store.authority == nil && control.requests.isEmpty)
		try await store.synchronize(isLocked: true, head: remote.head, with: control, now: 0)
		#expect(store.authority?.head == remote.head)
		#expect(control.requests == ["bootstrap", "offer", "send"])
		// Nothing to do while both heads agree.
		try await store.synchronize(isLocked: true, head: remote.head, with: control, now: 0)
		#expect(control.requests.count == 3)
	}

	@Test("TestTKADisablementFlow: only the right secret turns the lock off")
	func disablement() async throws {
		let signer = LockSigner()
		let genesis = try signer.genesis(secret: [7, 7])
		let control = FakeControl(try Authority(bootstrap: genesis), genesis: genesis)
		var store = LockStore()
		try await store.synchronize(isLocked: true, head: control.head, with: control, now: 0)
		control.state.withLock { $0.secret = [6, 6] }
		await #expect(throws: LockSyncError.disablementRejected) {
			try await store.synchronize(isLocked: false, head: nil, with: control, now: 0)
		}
		#expect(store.authority != nil)
		control.state.withLock { $0.secret = [7, 7] }
		try await store.synchronize(isLocked: false, head: nil, with: control, now: 0)
		#expect(try store.authority == nil && store.serialized(for: signer.key.publicKey) == nil)
	}

	@Test("TestTKASync: either side, or both after a fork, can be behind", arguments: [(0, 2), (2, 0), (1, 3), (0, 0)])
	func sync(
		local: Int,
		remote: Int
	) async throws {
		let signer = LockSigner()
		let genesis = try signer.genesis()
		var ours = LockStore()
		try ours.bootstrap(genesis, now: 0)
		var node = try Authority(bootstrap: genesis)
		if local > 0 {
			try signer.extend(&node, by: local, label: 1)
			try ours.inform(node.descendantsForTesting(), now: 0)
		}
		var theirs = try Authority(bootstrap: genesis)
		if remote > 0 { try signer.extend(&theirs, by: remote, label: 2) }
		let control = FakeControl(theirs, genesis: genesis)
		try await ours.synchronize(isLocked: true, head: theirs.head, with: control, now: 0)
		#expect(ours.authority?.head == control.head)
		#expect(control.state.withLock { $0.received } == local)
	}

	@Test("Updates that arrived stay applied when the final request fails; forged ones change nothing")
	func failures() async throws {
		let signer = LockSigner()
		let genesis = try signer.genesis()
		var remote = try Authority(bootstrap: genesis)
		try signer.extend(&remote, by: 2)
		let control = FakeControl(remote, genesis: genesis)
		control.state.withLock { $0.failsSending = true }
		var store = LockStore()
		await #expect(throws: LockSyncError.unavailable) {
			try await store.synchronize(isLocked: true, head: remote.head, with: control, now: 0)
		}
		#expect(store.authority?.head == remote.head)

		var forged = LockStore()
		let impostor = LockSigner()
		var other = try Authority(bootstrap: try impostor.genesis())
		try impostor.extend(&other, by: 1)
		try forged.bootstrap(genesis, now: 0)
		let hostile = FakeControl(other, genesis: genesis)
		await #expect(throws: LockSyncError.self) {
			try await forged.synchronize(isLocked: true, head: other.head, with: hostile, now: 0)
		}
		#expect(forged.authority?.head == genesis.hash)
	}

	@Test("TestSyncFromFarBehind, TestTKASyncTriggersCompact, and the stored form")
	func farBehind() async throws {
		let signer = LockSigner()
		let genesis = try signer.genesis()
		var remote = try Authority(bootstrap: genesis)
		try signer.extend(&remote, by: 100)
		let control = FakeControl(remote, genesis: genesis)
		var store = LockStore()
		try await store.synchronize(isLocked: true, head: remote.head, with: control, now: 0)
		// Everything is new, so nothing is discarded yet.
		#expect(store.authority?.updates.count == 101)

		try signer.extend(&remote, by: 800)
		control.state.withLock { $0.authority = remote }
		try await store.synchronize(isLocked: true, head: remote.head, with: control, now: 15 * Self.day)
		let compacted = try #require(store.authority)
		#expect(compacted.head == remote.head)
		// The first hundred are old: only those back to a checkpoint remain.
		#expect(compacted.updates.count < 901 && compacted.updates.count >= 800)

		let login = NetworkLockPrivateKey().publicKey
		let bytes = try #require(try store.serialized(for: login))
		var reopened = try LockStore(serialized: bytes.span, for: login)
		#expect(reopened.authority?.head == compacted.head)
		#expect(reopened.authority?.state == compacted.state)
		#expect(reopened.authority?.oldestAncestor == compacted.oldestAncestor)
		#expect(try reopened.serialized(for: login) == bytes)
		let other = NetworkLockPrivateKey().publicKey
		#expect(try LockStore(serialized: bytes.span, for: other).authority == nil)
		// Arrival times are stored too: two weeks later the rest is old.
		try reopened.compact(now: 40 * Self.day)
		#expect(try #require(reopened.authority).updates.count < 100)
		// Control can still find common ground with the compacted chain.
		try signer.extend(&remote, by: 60)
		#expect(try remote.missingUpdates(for: #require(reopened.authority).offer).count >= 60)
		for length in [0, 1, bytes.count / 2, bytes.count - 1] {
			let truncated = Array(bytes[..<length])
			#expect(throws: TailnetLockError.self) { try LockStore(serialized: truncated.span, for: login) }
		}
	}

	@Test("Damaged login metadata is an error, not another login's empty store")
	func damagedLogin() throws {
		var store = LockStore()
		try store.bootstrap(LockSigner().genesis(), now: 0)
		let login = NetworkLockPrivateKey().publicKey
		let bytes = try #require(try store.serialized(for: login))
		// The record ends with field 4: its key, a byte-string head and 32 bytes.
		let prefix = Array(bytes.dropLast(35))
		#expect(Array(bytes.suffix(35).prefix(3)) == [0x04, 0x58, 0x20])
		let owner = LockSigner.bytes(login)
		let damaged: [String: [UInt8]] = [
			"null": [0x04, 0xf6], "undefined": [0x04, 0xf7], "empty": [0x04, 0x40],
			"short": [0x04, 0x58, 0x1f] + owner.dropLast(), "long": [0x04, 0x58, 0x21] + owner + [0],
			"text": [0x04, 0x61, 0x61], "array": [0x04, 0x98, 0x20] + [UInt8](repeating: 1, count: 32),
			// An unknown field in its place keeps the map's count correct.
			"missing": [0x05, 0x58, 0x20] + owner,
		]
		for (name, field) in damaged {
			let record = prefix + field
			#expect(throws: TailnetLockError.invalidField, "\(name)") {
				try LockStore(serialized: record.span, for: login)
			}
		}
	}

	@Test("A store is written only if it can be read back")
	func limits() throws {
		let signer = LockSigner()
		let genesis = try signer.genesis()
		var authority = try Authority(bootstrap: genesis)
		try signer.extend(&authority, by: 3)
		var store = LockStore()
		try store.bootstrap(genesis, now: 0)
		try store.inform(authority.descendantsForTesting(), now: 0)
		let login = NetworkLockPrivateKey().publicKey
		let bytes = try #require(try store.serialized(for: login))
		var exact = LockStore.Limits()
		exact.updates = 4
		exact.bytes = bytes.count
		#expect(try store.serialized(for: login, limits: exact) == bytes)
		let reopened = try LockStore(serialized: bytes.span, for: login, limits: exact)
		#expect(reopened.authority?.head == authority.head)
		var (fewer, smaller) = (exact, exact)
		fewer.updates -= 1
		smaller.bytes -= 1
		for limits in [fewer, smaller] {
			#expect(throws: TailnetLockError.storeTooLarge) { try store.serialized(for: login, limits: limits) }
			#expect(throws: TailnetLockError.self) {
				try LockStore(serialized: bytes.span, for: login, limits: limits)
			}
		}
		// Nil still means unlocked, whatever the limits.
		#expect(try LockStore().serialized(for: login, limits: smaller) == nil)
	}
}

extension Authority {
	/// Every update after genesis, oldest first.
	fileprivate func descendantsForTesting() throws -> [AUM] {
		var state = try state(at: oldestAncestor)
		return try descendants(of: oldestAncestor, state: &state).map(\.update)
	}
}
