// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_runtime::stunner at tailscale-rs v0.7.1 (a2a56c41). Server discovery uses the IPv4 configuration,
// but DNS may return either family, just as the selected Rust lookup_host does.
package import Control
import ControlNative
package import NIOCore
import NIOPosix

package enum STUNServers {
	package typealias Resolve = @Sendable (String, UInt16) async -> SocketAddress?

	package static func endpoints(
		in map: DerpMap,
		resolve: Resolve = resolve
	) async -> [SocketAddress] {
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

	/// Resolves one server on a scoped worker thread; see <doc:STUNMessages#Choosing-servers>.
	package static func resolve(
		_ host: String,
		port: UInt16
	) async -> SocketAddress? {
		// Darwin's getaddrinfo resolves an empty name to loopback; Linux and Go reject it.
		guard !Task.isCancelled, !host.isEmpty else { return nil }
		// DNS runs only when a control map changes. A scoped worker keeps blocking
		// getaddrinfo off the cooperative executor and releases its queue/thread on
		// every exit, including cancellation. An already-running OS lookup cannot
		// be interrupted; join it before releasing the pool.
		let pool = NIOThreadPool(numberOfThreads: 1)
		pool.start()
		let address: SocketAddress?
		do {
			address = try await pool.runIfActive {
				try SocketAddress.makeAddressResolvingHost(host, port: Int(port))
			}
		} catch {
			// A failed or cancelled lookup leaves this server unresolved.
			address = nil
		}
		do {
			try await pool.shutdownGracefully()
		} catch {
			// The lookup result is already settled; a shutdown failure leaves
			// nothing further for this caller to release or report.
		}
		return Task.isCancelled ? nil : address
	}
}
