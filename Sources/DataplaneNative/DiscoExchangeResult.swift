// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Dataplane
import Keys
package import Transport

package struct DiscoExchangeResult: ~Copyable, Sendable {
	package var toPeers = PacketBatches<UnderlayDestination<DiscoAddress>>()
	package var pongs: [DiscoPong] = []
	package var pingReplies: [DiscoPingReply] = []
	/// Batch processing isolates malformed packets instead of dropping valid siblings.
	package var rejected: [DiscoExchangeError] = []
	var observations: [DiscoObservation] = []
	/// The key that signed each authenticated message, for Go's
	/// `checkAndUpdateDiscoKey` (DX6).
	var senders: [(peer: Transport::PeerID, key: DiscoPublicKey)] = []
}
