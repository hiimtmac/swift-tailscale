// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// How this node applies Tailnet Lock. A tailnet that uses it trusts only peers
/// whose node keys carry a signature from one of its signing keys, so a
/// compromised control server cannot add devices.
public struct TailnetLockStatus: Sendable, Equatable {
	/// A peer that control listed and this node refuses to talk to.
	public struct DroppedPeer: Sendable, Equatable {
		public enum Reason: Sendable, Equatable {
			/// Nobody signed the peer's node key.
			case missingSignature
			/// The signature is for another key, or no trusted key made it.
			case invalidSignature
			/// The device has since moved to a newer node key.
			case replacedKey
		}

		public let id: Int64
		public let stableID: String
		public let name: String
		public let nodeKey: String
		public let reason: Reason
	}

	/// Whether peers are verified. False when control says the tailnet is locked
	/// but this node has not been able to download the lock: all listed peers
	/// are then reachable, as in Tailscale's own client.
	public internal(set) var isEnforced: Bool
	/// Whether this node's own key lacks a valid signature. Other devices then
	/// ignore it until someone signs it, with `tailscale lock sign` for example.
	public internal(set) var isLockedOut: Bool
	/// Identifies the latest change to the signing keys, as `tailscale lock` prints it.
	public internal(set) var head: String?
	/// Sorted by ID.
	public internal(set) var droppedPeers: [DroppedPeer]
}
