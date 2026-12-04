// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Foundation
#if canImport(FoundationNetworking)
	import FoundationNetworking
#endif
import Tailscale
import TailscaleProxy
import TailscaleURLSession

/// Application work depends on a separately owned node and proxy.
struct TailnetRequests {
	let node: TailscaleNode
	let proxy: LocalProxy
	let options: FetchOptions

	func run() async throws(any Error) {
		if case .interactiveRequired(let login) = try await node.authorization() {
			print("Authorize this node: \(login)")
		}
		_ = try await node.ipv4Address()
		let endpoint = try await proxy.endpoint
		let configuration = HTTPRequests.configuration()
		try configuration.useTailscaleProxy(endpoint)
		let session = URLSession(configuration: configuration)
		defer { session.invalidateAndCancel() }
		try await HTTPRequests(options: options, session: session).run()
	}
}
