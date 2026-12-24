// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_runtime::stunner at tailscale-rs 83331e53. Server discovery uses the IPv4 configuration,
// but DNS may return either family, just as the selected Rust lookup_host does.
package import Control
import ControlNative
package import NIOCore
import NIOPosix

package enum STUNServers {
	package typealias Resolve = @Sendable (String, UInt16) async -> SocketAddress?
	/// A blocking lookup, run on a worker thread.
	typealias LookUp = @Sendable (String, Int) throws -> SocketAddress

	/// The servers in `map`, in order. Without `resolve`, hostnames are
	/// resolved one at a time on a single worker thread that this call
	/// starts only when the map has one. Cancellation returns at once: a running
	/// `getaddrinfo` cannot be interrupted, so its worker ends by itself after it.
	package static func endpoints(
		in map: DerpMap,
		resolve: Resolve? = nil
	) async -> [SocketAddress] {
		if let resolve { return await endpoints(in: map, using: resolve) }
		return await endpoints(in: map, lookUp: SocketAddress.makeAddressResolvingHost)
	}

	/// Tests replace the blocking `lookUp`.
	static func endpoints(in map: DerpMap, lookUp: @escaping LookUp) async -> [SocketAddress] {
		guard needsResolution(map) else { return await endpoints(in: map, using: { _, _ in nil }) }
		let pool = NIOThreadPool(numberOfThreads: 1)
		pool.start()
		defer { release(pool) }
		return await endpoints(in: map) { await Self.resolve($0, port: $1, on: pool, lookUp: lookUp) }
	}

	private static func endpoints(in map: DerpMap, using resolve: Resolve) async -> [SocketAddress] {
		var result: [SocketAddress] = []
		// Region order is not specified by Rust's HashMap. Stable order makes tests
		// and fallback behavior reproducible; node order within a region is preserved.
		for id in map.regions.keys.sorted() {
			for server in map.regions[id]!.nodes {
				guard !Task.isCancelled else { return [] }
				guard case .port(let port) = server.stunPort else { continue }
				switch server.ipv4 {
				case .disabled: continue
				case .fixed(let ip):
					do {
						try result.append(ip.socketAddress(port: Int(port)))
					} catch {
						// An unrepresentable configured address is not a usable STUN server.
					}
				case .useDNS:
					if let address = await resolve(server.hostname, port) { result.append(address) }
				}
			}
		}
		return result
	}

	/// Whether any eligible server in `map` is named rather than fixed.
	static func needsResolution(_ map: DerpMap) -> Bool {
		map.regions.values.contains { region in
			region.nodes.contains { server in
				guard case .port = server.stunPort, case .useDNS = server.ipv4 else { return false }
				return true
			}
		}
	}

	/// Resolves one server on a scoped worker thread; see <doc:STUNMessages#Choosing-servers>.
	package static func resolve(
		_ host: String,
		port: UInt16
	) async -> SocketAddress? {
		guard !Task.isCancelled, !host.isEmpty else { return nil }
		let pool = NIOThreadPool(numberOfThreads: 1)
		pool.start()
		defer { release(pool) }
		return await resolve(host, port: port, on: pool, lookUp: SocketAddress.makeAddressResolvingHost)
	}

	/// Resolves `host` on `pool`, keeping blocking getaddrinfo off the
	/// cooperative executor. Cancellation leaves a running lookup behind.
	private static func resolve(
		_ host: String,
		port: UInt16,
		on pool: NIOThreadPool,
		lookUp: @escaping LookUp
	) async -> SocketAddress? {
		// Darwin's getaddrinfo resolves an empty name to loopback; Linux and Go reject it.
		guard !Task.isCancelled, !host.isEmpty else { return nil }
		let address: SocketAddress?
		do {
			address = try await pool.runIfActive(eventLoop: MultiThreadedEventLoopGroup.singleton.any()) {
				try lookUp(host, Int(port))
			}.getAbandoningOnCancel()
		} catch {
			// A failed or cancelled lookup leaves this server unresolved.
			address = nil
		}
		return Task.isCancelled ? nil : address
	}

	/// Lets the worker end once its lookup has, without waiting for it.
	private static func release(_ pool: NIOThreadPool) {
		// The results are settled; a shutdown failure leaves nothing to report.
		pool.shutdownGracefully { _ in }
	}
}
