// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

// Go v1.106.3 `control/controlclient/direct.go` doLogin.

/// What a node sends when it registers on a tailnet that may be locked.
package struct LockRegistration: Sendable {
	/// The auth key without its signing material, which control must never see.
	package let authKey: String?
	/// A signature for the node key, or nil when nothing can sign it.
	package let nodeKeySignature: [UInt8]?
	/// Why an expired key's signature could not be carried over. Registration goes
	/// on without one, as in Go; peers then ignore this node until it is signed.
	package let resigningFailure: TailnetLockError?

	/// `expiredSignature` is the signature that control returned for the node key
	/// this registration replaces.
	package init(
		authKey: String?,
		nodeKey: NodePublicKey,
		networkLockKey: borrowing NetworkLockPrivateKey,
		expiredSignature: [UInt8]? = nil
	) throws(TailnetLockError) {
		let wrapped = authKey.flatMap(WrappedAuthKey.init)
		self.authKey = wrapped?.authKey ?? authKey
		if let expiredSignature {
			do {
				nodeKeySignature = try NodeKeySignature.resigning(
					expiredSignature,
					for: nodeKey,
					with: networkLockKey
				)
				resigningFailure = nil
			} catch {
				nodeKeySignature = nil
				resigningFailure = error
			}
		} else {
			nodeKeySignature = try wrapped?.sign(nodeKey)
			resigningFailure = nil
		}
	}
}
