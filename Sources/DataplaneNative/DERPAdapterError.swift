// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Dataplane
package import DERP

package enum DERPAdapterError: Error, Equatable, Sendable {
	case wrongTransport
	case client(ClientError)
}
