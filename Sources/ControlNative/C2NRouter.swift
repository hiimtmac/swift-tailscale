// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterpart: tailscale.com v1.106.3 ipn/ipnlocal/c2n.go (`RegisterC2N`,
// `RegisterC2NPrefix`, `handleC2N`, `handleC2NEcho`).

/// The c2n handlers a node serves, matched as Go's `handleC2N` matches them:
/// a handler for the method and path, then one for the path with any method,
/// then the first registered prefix. An unmatched path that some handler
/// serves with another method gets 405 `bad method`; any other gets 400
/// `unknown c2n path`.
package struct C2NRouter: Sendable {
	package typealias Handler = @Sendable (C2NRequest) async -> C2NResponse

	private struct Route: Hashable {
		let method: String?
		let path: String
	}

	private var routes: [Route: Handler] = [:]
	private var prefixes: [(prefix: String, handler: Handler)] = []

	package init() {}

	/// The handlers every node serves: Go's `/echo` test handler, which
	/// returns the request body for any method.
	package static var standard: Self {
		var router = Self()
		router.register("/echo") { request in C2NResponse(body: request.body) }
		return router
	}

	/// Registers `handler` for `pattern`, `"METHOD /path"` or `"/path"` for any
	/// method. Registering a pattern twice is a programming error, as in Go.
	package mutating func register(
		_ pattern: String,
		handler: @escaping Handler
	) {
		let route: Route
		if let space = pattern.firstIndex(of: " ") {
			route = Route(method: String(pattern[..<space]), path: String(pattern[pattern.index(after: space)...]))
		} else {
			route = Route(method: nil, path: pattern)
		}
		precondition(routes[route] == nil, "duplicate c2n handler for \(pattern)")
		routes[route] = handler
	}

	/// Registers `handler` for every path beginning with `prefix`, which ends
	/// in `/`. Prefixes are tried in registration order after exact paths.
	package mutating func registerPrefix(
		_ prefix: String,
		handler: @escaping Handler
	) {
		precondition(prefix.hasSuffix("/"), "c2n prefix \(prefix) must end in /")
		precondition(!prefixes.contains { $0.prefix == prefix }, "duplicate c2n prefix \(prefix)")
		prefixes.append((prefix, handler))
	}

	package func handle(_ request: C2NRequest) async -> C2NResponse {
		if let handler = routes[Route(method: request.method, path: request.path)]
			?? routes[Route(method: nil, path: request.path)]
			?? prefixes.first(where: { request.path.hasPrefix($0.prefix) })?.handler
		{
			return await handler(request)
		}
		if routes.keys.contains(where: { $0.path == request.path }) {
			return .error("bad method", status: 405)
		}
		return .error("unknown c2n path", status: 400)
	}
}
