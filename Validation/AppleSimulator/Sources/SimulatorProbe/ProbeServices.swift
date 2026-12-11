// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOPosix
import Tailscale
import TailscaleProxy

/// Structured node and proxy lifetimes. Each scope joins its service before
/// returning, and preserves the initiating error when cleanup also fails.
enum ProbeServices {
	static func withNode<Result: Sendable>(
		_ configuration: ProbeConfiguration,
		hostname: String,
		_ body: (TailscaleNode) async throws(any Error) -> Result
	) async throws(any Error) -> Result {
		let node = try TailscaleNode(
			configuration: .init(controlURL: configuration.controlURL, hostname: hostname, ephemeral: true),
			authKey: configuration.authKey
		)
		return try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try await node.run() }
			do {
				guard case .authorized = try await node.authorization() else {
					throw ProbeFailure.interactiveAuthorization
				}
				_ = try await node.ipv4Address()
				let result = try await body(node)
				await node.shutdown()
				try await group.waitForAll()
				return result
			} catch {
				await node.shutdown()
				do {
					try await group.waitForAll()
				} catch {
					// Keep the probe failure that initiated shutdown.
				}
				throw error
			}
		}
	}

	static func withProxy<Result: Sendable>(
		node: TailscaleNode,
		protocol kind: ProxyProtocol,
		_ body: (LocalProxy, ProxyEndpoint) async throws(any Error) -> Result
	) async throws(any Error) -> Result {
		let proxy = LocalProxy(protocol: kind)
		return try await MultiThreadedEventLoopGroup.withEventLoopGroup(numberOfThreads: 1) { loops in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask { try await proxy.run(node: node, on: loops) }
				do {
					let result = try await body(proxy, proxy.endpoint)
					await proxy.shutdown()
					try await group.waitForAll()
					return result
				} catch {
					await proxy.shutdown()
					do {
						try await group.waitForAll()
					} catch {
						// Keep the probe failure that initiated shutdown.
					}
					throw error
				}
			}
		}
	}
}
