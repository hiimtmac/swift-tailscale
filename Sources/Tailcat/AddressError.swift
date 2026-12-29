// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import CBOR

/// Why a string is not a usable Tailcat address. Addresses come from untrusted
/// places (pasted text, DNS TXT records), so every malformed input is an error.
package enum AddressError: Error, Sendable, Equatable {
	/// The address does not start with the case-sensitive `tc` prefix.
	case missingPrefix
	case invalidBase64
	case invalidCBOR(CBORError)
	/// A field has the wrong CBOR type, length or value range.
	case invalidField
	/// A region list contains a CBOR null.
	case nullRegion
	/// A region's node list contains a CBOR null.
	case nullNode
	/// The pre-shared key is not 32 bytes, or 16 for a hybrid address.
	case invalidPresharedKeyLength(Int)
}
