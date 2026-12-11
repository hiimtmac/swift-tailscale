// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go reference: wgengine/magicsock Conn.discoInfo (discoInfoForKnownPeerLocked).
import Compatibility
import Disco
import Keys

/// Agreements for configured peers' Disco keys, owned beside the local key by
/// DiscoExchange (DX3); Go keeps the same per-key cache in `Conn.discoInfo`.
/// Entries are noncopyable `SharedKey` values in unique storage. The Copyable
/// index holds only public keys and slots. Removing an entry destroys its only
/// owner, which releases the agreement through SharedSecret's final-owner cleanup.
struct DiscoSharedKeys: ~Copyable, Sendable {
	private var entries = UniqueArray<SharedKey>()
	private var slots: [PeerIndexKey<Keys::Disco>: Int] = [:]

	init() {}

	var count: Int { entries.count }

	/// Callers admit `peer` as a configured Disco key first; only then may an
	/// agreement be computed and kept.
	mutating func open(
		_ bytes: Span<UInt8>,
		from peer: DiscoPublicKey,
		using key: borrowing DiscoKeyPair
	) throws(CryptoError) -> [UInt8] {
		let slot: Int
		do {
			slot = try self.slot(for: peer, using: key)
		} catch {
			// Same mapping as the uncached CryptoBox.open.
			throw .authenticationFailed
		}
		return try CryptoBox.open(bytes, with: entries[slot])
	}

	mutating func seal(
		_ plaintext: Span<UInt8>,
		to peer: DiscoPublicKey,
		using key: borrowing DiscoKeyPair
	) throws(CryptoError) -> UniqueArray<UInt8> {
		let slot: Int
		do {
			slot = try self.slot(for: peer, using: key)
		} catch {
			// Same mapping as the uncached CryptoBox.seal.
			throw .encryptionFailed
		}
		return try CryptoBox.seal(plaintext, with: entries[slot])
	}

	/// Destroys the agreement of every Disco key that no configured peer uses.
	mutating func retain(configuredIn database: borrowing PeerDatabase) {
		var slot = 0
		while slot < entries.count {
			if database.lookup(.discoKey(entries[slot].peer)) != nil {
				slot += 1
			} else {
				remove(at: slot)
			}
		}
	}

	private mutating func slot(
		for peer: DiscoPublicKey,
		using key: borrowing DiscoKeyPair
	) throws(KeyAgreementError) -> Int {
		let index = PeerIndexKey(peer)
		if let slot = slots[index] { return slot }
		try entries.append(SharedKey(peer: peer, using: key))
		slots[index] = entries.count - 1
		return entries.count - 1
	}

	private mutating func remove(at slot: Int) {
		slots.removeValue(forKey: PeerIndexKey(entries[slot].peer))
		let last = entries.removeLast()
		// When `slot` was the last entry, `last` is the removed key; its scope ends here.
		guard slot < entries.count else { return }
		slots[PeerIndexKey(last.peer)] = slot
		_ = exchange(&entries[slot], with: last)
	}
}
