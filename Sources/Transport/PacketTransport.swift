// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility
package import Tunnel

/// The dataplane's connection to a local endpoint carrying complete cleartext IP packets.
/// Send delivers packets to that endpoint; receive takes packets it emitted.
/// Underlay UDP addresses, encryption, routing and filtering belong to the dataplane.
/// Lifecycle, batching and reference semantics are described in the Netstack catalog's PacketBoundary article. (Transport does not import Netstack, so use plain text rather than a doc link.)
package protocol PacketTransport: Sendable, ~Copyable {
	associatedtype Failure: Error

	/// Transfer a batch in delivery order. Success means local acceptance, not remote delivery.
	/// An empty batch is a no-op. Failure may follow partial acceptance; never replay the
	/// entire batch automatically. Ownership transfers even on failure or cancellation.
	func send(_ packets: consuming UniqueArray<Packet>) async throws(Failure)

	/// Receive a nonempty batch, waiting when no packet is ready. Nil is permanent EOF.
	/// There is one receive caller, which may overlap a send. Batch boundaries have no
	/// wire meaning. An adapter for fallible iterators returns the successful prefix,
	/// throws the pending error on the next call, and retains the remaining items.
	/// Cancellation must wake a suspended receive and be represented in Failure.
	func receive() async throws(Failure) -> UniqueArray<Packet>?
}
