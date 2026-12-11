// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum NetworkEvent: Equatable, Sendable {
	case interfaceUpsert(NetworkInterface)
	case interfaceRemoved(InterfaceID)
	case addressUpsert(InterfaceID, InterfaceAddress)
	case addressRemoved(InterfaceID, InterfaceAddress)
	case routeUpsert(InterfaceID, NetworkRoute)
	case routeRemoved(InterfaceID, NetworkRoute)
}
