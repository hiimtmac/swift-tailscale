// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import CBOR

/// Failures of Tailnet Lock verification. Each rejects the message or signature.
package enum TailnetLockError: Error, Equatable {
	case encoding(CBORError)
	/// A field has the wrong CBOR type or range, or its text is not UTF-8.
	case invalidField
	case duplicateField
	case invalidHashText
	/// A message violates the static rules in Go's `StaticValidate`.
	case invalidMessage(String)
	case unknownKey
	case unsupportedKeyKind(UInt8)
	case invalidKeyLength
	case invalidSignature
	case unsigned
	/// The signature is for a different node key.
	case wrongNodeKey
	case malformedSignature(String)
	case parentMismatch
	case missingUpdate
	case stateIDMismatch
	case duplicateKey
	case lastKey
	case iterationLimit
	case alreadyInitialized
	case notCheckpoint
	case emptyUpdate
	case ambiguousChain
	/// Two chains share no update that both sides still hold.
	case noIntersection
	/// The stored form exceeds ``LockStore/Limits``.
	case storeTooLarge
}
