// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_runtime::stunner at tailscale-rs 850e4b73. Server discovery uses the IPv4 configuration,
// but DNS may return either family, just as the selected Rust lookup_host does.
package import Control
import ControlNative
package import NIOCore
import NIOPosix

package enum STUNServers {
	package typealias Resolve = @Sendable (String, UInt16) async -> SocketAddress?

	/// The servers in `map`, in order. Without `resolve`, hostnames are
	/// resolved one at a time on a single worker thread that this call
	/// starts only when the map has one and joins before returning.
	package static func endpoints(
		in map: DerpMap,
		resolve: Resolve? = nil
	) async -> [SocketAddress] {
		if let resolve { return await endpoints(in: map, using: resolve) }
		guard needsResolution(map) else { return await endpoints(in: map, using: { _, _ in nil }) }
		let pool = NIOThreadPool(numberOfThreads: 1)
		pool.start()
		let result = await endpoints(in: map, using: { host, port in await Self.resolve(host, port: port, on: pool) })
		await join(pool)
		return result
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
		let address = await resolve(host, port: port, on: pool)
		await join(pool)
		return Task.isCancelled ? nil : address
	}

	/// Resolves `host` on `pool`, keeping blocking getaddrinfo off the
	/// cooperative executor. An already-running OS lookup cannot be
	/// interrupted; the caller joins it when it releases the pool.
	private static func resolve(
		_ host: String,
		port: UInt16,
		on pool: NIOThreadPool
	) async -> SocketAddress? {
		// Darwin's getaddrinfo resolves an empty name to loopback; Linux and Go reject it.
		guard !Task.isCancelled, !host.isEmpty else { return nil }
		let address: SocketAddress?
		do {
			address = try await pool.runIfActive {
				try SocketAddress.makeAddressResolvingHost(host, port: Int(port))
			}
		} catch {
			// A failed or cancelled lookup leaves this server unresolved.
			address = nil
		}
		return Task.isCancelled ? nil : address
	}

	/// Releases the worker on every exit, including cancellation.
	private static func join(_ pool: NIOThreadPool) async {
		do {
			try await pool.shutdownGracefully()
		} catch {
			// The lookup results are already settled; a shutdown failure leaves
			// nothing further for this caller to release or report.
		}
	}
}
