// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control

package struct STUNResponse: Sendable, Equatable {
	package let transaction: STUNTransactionID
	package let address: SocketAddressText
}
