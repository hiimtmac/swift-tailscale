// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Tailscale

/// Failures of Tailcat servers and clients. Socket operations report
/// `NodeError` through `SocketScopeError`, as on a
/// tailnet node.
public enum TailcatError: Error, Sendable, Equatable {
	/// The text is not a valid Tailcat address.
	case invalidAddress
	/// The hostname has no TXT record beginning with `tailcat=`.
	case discoveryRecordMissing
	/// The address predates separate disco keys; the server must generate a new one.
	case legacyAddress
	/// The DERP map could not be fetched or decoded, and no cached copy exists.
	case derpMapUnavailable
	/// The address or configuration names a region the DERP map does not have
	/// (0: none at all; -1: no region of the map answered or exists).
	case unknownRegion(Int64)
	/// The identity's JSON is malformed or its keys are invalid.
	case invalidIdentity
	/// No identity file exists at the path.
	case identityNotFound
	/// An identity file could not be read or written.
	case identityIO(String)
	/// An identity file already exists and overwriting was not requested.
	case identityExists
	/// The text is not a node public key (`nodekey:` and 64 hex digits).
	case invalidPublicKey(String)
	/// A service of the running server or client failed.
	case node(NodeError)
}
