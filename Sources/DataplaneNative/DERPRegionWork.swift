// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
package import Control
import Dataplane

/// One scoped connection attempt. The runner must return on cancellation and
/// must not retain these callbacks beyond its scope. Generation checks reject
/// callbacks after configuration changes or removal.
package struct DERPRegionWork: Sendable {
	package let id: Int
	package let region: DerpRegion
	package let outbound: DERPOutboundBatches
	package let ready: @Sendable () async -> Void
	/// D15: the established connection's local address, if known, so a network
	/// change that removes it restarts the connection.
	package let bound: @Sendable (IPAddress?) async -> Void
	package let activity: @Sendable () async -> Void
	/// Delivers the packets decoded from one read; records activity once.
	package let receiveBatch: @Sendable ([DERPDatagram]) async -> Void

	package func receive(_ packet: DERPDatagram) async {
		await receiveBatch([packet])
	}
}
