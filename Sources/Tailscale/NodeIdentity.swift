// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative
import Keys

/// Persistent private identity, transferred into one node. Loading the same
/// identity later retains machine/node keys and generates fresh discovery keys.
public struct NodeIdentity: ~Copyable, Sendable {
	let state: PersistState
	/// The key file this identity was loaded from; a regenerated node key is saved there.
	let keyFile: String?

	public init() {
		state = PersistState()
		keyFile = nil
	}

	init(
		state: consuming PersistState,
		keyFile: String?
	) {
		self.state = state
		self.keyFile = keyFile
	}

	/// Imports the same JSON representation used by keyFile, without filesystem
	/// access. The caller owns storage, encryption and access synchronization.
	public init(serialized bytes: Span<UInt8>) throws(NodeError) {
		do {
			state = try KeyFile.decode(bytes)
		} catch {
			throw .identityRead
		}
		keyFile = nil
	}

	/// Explicitly copies private identity into caller-owned JSON bytes. These
	/// bytes are secrets: Array/String copies are not securely erased. Export
	/// before transferring identity into a node; running nodes do not export keys.
	public borrowing func export() throws(NodeError) -> [UInt8] {
		do {
			return try KeyFile.encode(state)
		} catch {
			throw .identityWrite
		}
	}

	/// Purpose-prefixed public identifiers, consistent with NodeInfo key text.
	public var machinePublicKey: String { state.machineKey.importKey().publicKey.description }
	public var nodePublicKey: String { state.nodeKey.importKey().publicKey.description }
	public var networkLockPublicKey: String { state.networkLockKey.importKey().publicKey.description }

	/// Loads existing keys or creates and saves new ones. Callers must serialize
	/// access to a shared path; writes replace the file atomically. A node running
	/// with this identity saves a regenerated node key back to the same file.
	///
	/// The file must be a regular file owned by the current user with no group or
	/// other permissions (mode `0600`); otherwise loading throws
	/// ``NodeError/identityInsecure``. Fix the file's owner or mode to keep its
	/// device. ``BadFormatBehavior/overwrite`` replaces only keys that do not
	/// parse, never a valid identity.
	public init(
		keyFile path: String,
		badFormat: BadFormatBehavior = .error
	) async throws(NodeError) {
		keyFile = path
		do {
			state = try await KeyFile.load(at: path, badFormat: badFormat == .error ? .error : .overwrite)
		} catch {
			switch error {
			case .read: throw .identityRead
			case .insecure: throw .identityInsecure
			case .write: throw .identityWrite
			case .cancelled: throw .cancelled
			}
		}
	}

	public var debugDescription: String { "NodeIdentity([redacted])" }

	func clone() -> Self {
		Self(state: state.clone(), keyFile: keyFile)
	}

	/// The same machine and network-lock keys with a new node key, as Go's
	/// controlclient regenerates an expired node key.
	func replacingNodeKey() -> Self {
		Self(
			state: PersistState(
				machineKey: state.machineKey.clone(),
				networkLockKey: state.networkLockKey.clone(),
				nodeKey: NodeKeyPair().export()
			),
			keyFile: keyFile
		)
	}

	/// The same machine key with a fresh login: new node and network-lock keys,
	/// the identity ``TailscaleNode/logout()`` switches to once control accepts the
	/// logout. Use it to sign out when control cannot be reached: after
	/// `logout()` throws `controlUnavailable` or `timedOut`, or is cancelled by
	/// the application's own deadline, shut the node down and run a new node with the result
	/// and no auth key. Control was not told, so it keeps the old node key
	/// until that key expires or this machine signs in again.
	///
	/// An identity loaded from a key file saves the new keys there, replacing the
	/// file atomically, before this returns, so a relaunch cannot restore the old
	/// login. Throws ``NodeError/identityWrite`` if that fails, leaving the file
	/// unchanged; load it again to retry. Save an in-memory identity yourself
	/// with ``export()``.
	public consuming func replacingLogin() async throws(NodeError) -> NodeIdentity {
		let replacement = loginReplacement()
		if let path = replacement.keyFile {
			do { try await KeyFile.save(replacement.state, at: path) } catch {
				throw error == .cancelled ? .cancelled : .identityWrite
			}
		}
		return replacement
	}

	/// The same machine key with new node and network-lock keys, as Go's
	/// TryLogout clears the persisted login; the next registration is fresh.
	func loginReplacement() -> Self {
		Self(
			state: PersistState(
				machineKey: state.machineKey.clone(),
				networkLockKey: NetworkLockKeyPair().export(),
				nodeKey: NodeKeyPair().export()
			),
			keyFile: keyFile
		)
	}

	var nodeKey: NodePublicKey { state.nodeKey.importKey().publicKey }
}

/// Whether explicitly loading a malformed identity file may replace its keys.
/// Valid keys are never replaced, even in a file with insecure permissions.
public enum BadFormatBehavior: Sendable {
	case error
	case overwrite
}
