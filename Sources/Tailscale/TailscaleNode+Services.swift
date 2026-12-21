// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterpart: tailscale.com v1.106.3 tsnet/tsnet.go (`ListenService`,
// `ServiceListener.Close`).

import Control
import Netstack

extension TailscaleNode {
	/// Hosts a port of a Tailscale Service for the scope of `body`, as Go's
	/// tsnet `ListenService` does in TCP mode.
	///
	/// The node reports the Service to control while any of its listeners is
	/// open, and accepts connections on the Service's addresses once control
	/// assigns them: an administrator must define the Service, approve this
	/// node as a host, and grant clients access. Only a tagged node can host a
	/// Service. A Service with several ports needs one listener per port.
	/// Connections arrive at the listener directly, from the client's tailnet
	/// address, rather than through a local proxy as in Go.
	///
	/// - Parameters:
	///   - service: The Service's name with its `svc:` prefix, such as `svc:web`.
	///   - port: The TCP port to accept connections on; not 0.
	/// - Throws: ``NodeError/invalidServiceName``, ``NodeError/untaggedServiceHost``,
	///   ``NodeError/servicePortInUse``, or ``NodeError/invalidAddress`` for port 0,
	///   as ``SocketScopeError/operation(_:)``.
	public func withServiceListener<R: Sendable, E: Error>(
		_ service: String,
		port: UInt16,
		body: @Sendable (borrowing ServiceListener) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		guard VIPService.isValidName(service) else { throw .operation(.invalidServiceName) }
		guard port != 0 else { throw .operation(.invalidAddress) }
		let listener: ServiceListener
		do throws(NodeError) {
			listener = try await openServiceListener(service, port: port)
		} catch {
			throw .operation(error)
		}
		let result: Result<R, SocketScopeError<E>>
		do {
			result = .success(try await listener.withScope(body: body))
		} catch {
			result = .failure(error)
		}
		withdrawService(service, port: port)
		return try result.get()
	}

	private func openServiceListener(
		_ service: String,
		port: UInt16
	) async throws(NodeError) -> ServiceListener {
		let (stack, lifetime): (UserspaceStack, SocketLifetime)
		do {
			(stack, lifetime) = try await readyStack()
		} catch {
			throw .service(error, in: .stack)
		}
		let local = try await selfNode()
		guard !local.tags.isEmpty else { throw .untaggedServiceHost }
		guard serviceHosting.open(service, port: port) else { throw .servicePortInUse }
		let raw: Netstack::TCPListener
		do {
			raw = try await stack.openTCPCatchAllListener(.service(service, port: port))
		} catch {
			serviceHosting.close(service, port: port)
			throw lifetime.error(error) == .restarted ? .restarted : .service(error, in: .stack)
		}
		publishServices()
		let name = String(service.dropFirst("svc:".count))
		return ServiceListener(
			TCPListener(raw, lifetime: lifetime),
			service: service,
			port: port,
			fqdn: local.tailnet.map { "\(name).\($0)" }
		)
	}

	private func withdrawService(
		_ service: String,
		port: UInt16
	) {
		serviceHosting.close(service, port: port)
		publishServices()
	}

	/// Hands the new Services hash to the running runtime, which sends it to
	/// control; a later runtime starts with the current one.
	private func publishServices() {
		services?.advertiseServices(hash: serviceHosting.services.servicesHash)
	}
}
