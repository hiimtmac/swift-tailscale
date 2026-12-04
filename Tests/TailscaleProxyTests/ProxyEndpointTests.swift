// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOPosix
import Tailscale
@_spi(AdapterSupport) @testable import TailscaleProxy
import Testing
@Suite("Bound proxy endpoints", .timeLimit(.minutes(1)))
struct ProxyEndpointTests {
	@Test(
		"Endpoint readiness needs no lifecycle provider and survives another waiter's cancellation",
		arguments: [false, true]
	)
	func readiness(ipv6: Bool) async throws(any Error) {
		let proxy = LocalProxy(protocol: .httpConnect)
		let node = try TailscaleNode()
		try await withThrowingTaskGroup(of: Void.self) { cancelled in
			cancelled.addTask {
				do {
					_ = try await proxy.endpoint
					Issue.record("Cancelled waiter became ready")
				} catch ProxyError.transport(let error) {
					#expect(error is CancellationError)
				}
			}
			while await proxy.endpointWaiterCount == 0 { try Task.checkCancellation(); await Task.yield() }
			cancelled.cancelAll()
			try await cancelled.waitForAll()
		}
		try await MultiThreadedEventLoopGroup.withEventLoopGroup(numberOfThreads: 1) { loops in
			try await withThrowingDiscardingTaskGroup { tasks in
				tasks.addTask { try await proxy.run(node: node, on: loops, ipv6: ipv6) }
				let first = try await proxy.endpoint
				let second = try await proxy.endpoint
				#expect(first.host == (ipv6 ? "::1" : "127.0.0.1"))
				#expect(first.port > 0)
				#expect(first.port == second.port)
				#expect(first.protocolKind == .httpConnect)
				#expect(!String(describing: first).contains(proxy.credentials.password))
				#expect(!String(reflecting: first).contains(proxy.credentials.username))
				await proxy.shutdown()
			}
		}
		do {
			_ = try await proxy.endpoint
			Issue.record("A stopped proxy exposed an endpoint")
		} catch ProxyError.stopped {
			// Preserve the stopped state instead of waiting forever.
		}
		#expect(await node.state.phase == .idle)
	}

	@Test("Without a supplied group, successive proxies run on NIO's shared group and leave it running")
	func sharedEventLoopGroup() async throws(any Error) {
		let node = try TailscaleNode()
		var ports: [Int] = []
		for _ in 0..<2 {
			let proxy = LocalProxy(protocol: .socks5)
			try await withThrowingDiscardingTaskGroup { tasks in
				tasks.addTask { try await proxy.run(node: node) }
				let endpoint = try await proxy.endpoint
				#expect(endpoint.host == "127.0.0.1")
				#expect(endpoint.protocolKind == .socks5)
				ports.append(endpoint.port)
				await proxy.shutdown()
			}
		}
		#expect(ports.allSatisfy { $0 > 0 })
		#expect(await node.state.phase == .idle)
		// Stopping both proxies did not shut down the shared group.
		try await MultiThreadedEventLoopGroup.singleton.next().submit {}.get()
	}

	@Test("A19: cancelling a running proxy returns normally, and its endpoint then reports stopped")
	func cancelledRunReturns() async throws(any Error) {
		let node = try TailscaleNode()
		for _ in 0..<20 {
			let proxy = LocalProxy(protocol: .httpConnect)
			try await MultiThreadedEventLoopGroup.withEventLoopGroup(numberOfThreads: 1) { loops in
				try await withThrowingTaskGroup(of: Void.self) { tasks in
					tasks.addTask { try await proxy.run(node: node, on: loops) }
					_ = try await proxy.endpoint
					tasks.cancelAll()
					try await tasks.waitForAll()
				}
			}
			do {
				_ = try await proxy.endpoint
				Issue.record("A cancelled proxy exposed an endpoint")
			} catch ProxyError.stopped {
				// Cancellation is not a startup failure.
			}
		}
	}

	@Test("Shutdown before startup wakes endpoint waiters")
	func stoppedBeforeBinding() async throws(any Error) {
		let proxy = LocalProxy(protocol: .httpConnect)
		try await withThrowingDiscardingTaskGroup { tasks in
			tasks.addTask {
				do {
					_ = try await proxy.endpoint
					Issue.record("A stopped proxy exposed an endpoint")
				} catch ProxyError.stopped {
					// Preserve the stopped state instead of waiting forever.
				}
			}
			await proxy.shutdown()
		}
	}

	@Test("A bind failure wakes an existing waiter with the same failure")
	func bindFailure() async throws(any Error) {
		let node = try TailscaleNode()
		let first = LocalProxy(protocol: .httpConnect)
		let second = LocalProxy(protocol: .httpConnect)
		try await MultiThreadedEventLoopGroup.withEventLoopGroup(numberOfThreads: 1) { loops in
			try await withThrowingDiscardingTaskGroup { tasks in
				tasks.addTask { try await first.run(node: node, on: loops) }
				let endpoint = try await first.endpoint
				async let waiting = second.endpoint
				while await second.endpointWaiterCount == 0 { try Task.checkCancellation(); await Task.yield() }
				do {
					try await second.run(node: node, on: loops, port: UInt16(endpoint.port))
					Issue.record("An occupied port must fail to bind")
				} catch ProxyError.transport(let error) {
					do {
						_ = try await waiting
						Issue.record("A failed proxy exposed an endpoint")
					} catch ProxyError.transport(let waitingError) {
						#expect(String(describing: error) == String(describing: waitingError))
					}
				}
				await first.shutdown()
			}
		}
	}

	@Test("Credentials print, debug-print and dump without the password")
	func redactedCredentials() {
		let credentials = ProxyCredentials(username: "visible-user", password: "secret-password")
		var dumped = ""
		dump(credentials, to: &dumped)
		for text in ["\(credentials)", String(reflecting: credentials), dumped] {
			#expect(text.contains("visible-user"))
			#expect(!text.contains("secret-password"))
		}
	}
}
