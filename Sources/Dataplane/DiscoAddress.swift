// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Disco
package import Keys
package import Tunnel

package import struct Disco.Endpoint

/// The transport supplies this origin; a packet cannot claim to have arrived by DERP.
package enum DiscoAddress: Hashable, Sendable {
	case udp(Endpoint)
	case relay(NodePublicKey)

	package var isRelay: Bool {
		if case .relay = self { true } else { false }
	}
}

extension DiscoAddress: HandshakeSourceConvertible {
	/// A UDP sender's address and port, or a relay sender's node key (W8).
	package var handshakeSource: HandshakeSource {
		switch self {
		case .udp(let endpoint): HandshakeSource(addressV6: endpoint.addressV6, port: endpoint.port)
		case .relay(let key): HandshakeSource(relay: key)
		}
	}
}
