// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative
import Keys
import Logging
import TailnetLock

/// The node's copy of the tailnet's lock and its file. Map deliveries take turns,
/// so ``apply(_:control:now:)`` never overlaps itself.
actor NodeLock {
	struct Result: Sendable {
		var snapshot: NetmapSnapshot
		var status: TailnetLockStatus?
		/// The head to report to control; empty without a lock.
		var head: String
		var issue: NodeError?
	}

	private let limits: LockStore.Limits
	private var enforcer = LockEnforcer()
	private var path: String?
	/// The login whose lock this is.
	private var login: NetworkLockPublicKey?
	/// The store revision that the file holds.
	private var savedRevision = 0

	init(limits: LockStore.Limits = LockStore.Limits()) {
		self.limits = limits
	}

	static func path(beside keyFile: String) -> String { keyFile + ".tailnet-lock" }

	/// Loads the stored lock for `login`, and returns its head. A runtime restart
	/// with the same login keeps the lock already in memory. An unreadable file
	/// stops the node, because continuing would accept unsigned peers.
	func open(
		at path: String?,
		for login: NetworkLockPublicKey
	) async throws(NodeError) -> String {
		if self.login != login {
			enforcer = LockEnforcer()
			self.path = path
			var stored: [UInt8]?
			do throws(KeyFileError) {
				if let path { stored = try await PrivateFile.load(at: path, maximumBytes: Int64(limits.bytes)) }
			} catch {
				if error == .cancelled { throw .cancelled }
				throw Self.unreadable(error)
			}
			if let stored {
				do {
					enforcer = LockEnforcer(store: try LockStore(serialized: stored.span, for: login, limits: limits))
				} catch {
					throw Self.unreadable(error)
				}
			}
			savedRevision = enforcer.store.revision
			self.login = login
		}
		return enforcer.store.authority?.head.description ?? ""
	}

	private static func unreadable(_ failure: any Error) -> NodeError {
		Logger.current.error("The stored Tailnet Lock cannot be used", metadata: ["failure": "\(failure)"])
		return .tailnetLockUnreadable
	}

	func apply(
		_ snapshot: NetmapSnapshot,
		control: some LockControl,
		now: Int64
	) async -> Result {
		var issue: NodeError?
		// A copy, because an actor cannot lend its property across an await.
		var updated = enforcer
		do throws(LockSyncError) {
			try await updated.synchronize(with: control, for: snapshot, now: now)
		} catch .cancelled {
			// The runtime is ending.
		} catch {
			Logger.current.warning("Tailnet Lock could not be synchronized", metadata: ["failure": "\(error)"])
		}
		enforcer = updated
		do throws(KeyFileError) { try await save() } catch {
			if error != .cancelled { issue = .tailnetLockNotSaved }
		}
		var snapshot = snapshot
		let listed = snapshot.peers
		let outcome = enforcer.enforce(on: &snapshot)
		return Result(
			snapshot: snapshot,
			status: Self.status(outcome, listed: listed),
			head: enforcer.store.authority?.head.description ?? "",
			issue: issue
		)
	}

	/// Writes a changed lock, and removes the file once the tailnet is unlocked.
	/// A failure, including a lock too large to read back, keeps the previous file
	/// and leaves `savedRevision` unchanged, so the next map tries again.
	private func save() async throws(KeyFileError) {
		guard let path, let login else { return }
		let revision = enforcer.store.revision
		guard revision != savedRevision else { return }
		let bytes: [UInt8]?
		do {
			bytes = try enforcer.store.serialized(for: login, limits: limits)
		} catch {
			throw .write
		}
		if let bytes {
			try await PrivateFile.save(bytes, at: path)
		} else {
			try await PrivateFile.remove(at: path)
		}
		savedRevision = revision
	}

	private static func status(
		_ outcome: LockEnforcer.Outcome,
		listed: [Int64: Control::Node]
	) -> TailnetLockStatus? {
		switch outcome {
		case .unlocked: return nil
		case .unverified:
			return TailnetLockStatus(isEnforced: false, isLockedOut: false, head: nil, droppedPeers: [])
		case .enforced(let head, let dropped, let isSelfSigned):
			return TailnetLockStatus(
				isEnforced: true,
				isLockedOut: !isSelfSigned,
				head: head.description,
				droppedPeers: dropped.sorted { $0.key < $1.key }.compactMap { id, rejection in
					listed[id].map { peer in
						TailnetLockStatus.DroppedPeer(
							id: id,
							stableID: peer.stableId,
							name: peer.name,
							nodeKey: peer.key.description,
							reason: reason(rejection)
						)
					}
				}
			)
		}
	}

	private static func reason(_ rejection: LockFilter.Rejection) -> TailnetLockStatus.DroppedPeer.Reason {
		switch rejection {
		case .unsigned: .missingSignature
		case .invalid: .invalidSignature
		case .replacedKey: .replacedKey
		}
	}
}
