// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterpart: tailscale.com v1.106.3 ipn/ipnlocal/serve.go
// (`handleC2NVIPServicesGet`).

package import Control
import NIOHTTP1

extension C2NRouter {
	/// Serves Go's `GET /vip-services`: the Tailscale Services this node
	/// hosts and their hash, which control fetches when `Hostinfo.ServicesHash`
	/// changes.
	package mutating func registerVIPServices(_ services: @escaping @Sendable () async -> [VIPService]) {
		register("GET /vip-services") { _ in
			let list = await services()
			return C2NResponse(
				headers: HTTPHeaders([("Content-Type", "application/json")]),
				body: Array(list.c2nResponseJSON.utf8)
			)
		}
	}
}
