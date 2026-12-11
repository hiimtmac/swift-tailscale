// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Foundation
import NIOCore
import Tailscale
@_spi(AdapterSupport) import TailscaleProxy
import TailscaleURLSession

/// The native URLSession/managed-proxy matrix run inside an iOS app process.
struct ProbeScenarios {
	let model: ProbeModel
	let configuration: ProbeConfiguration
	let clock = ContinuousClock()

	private var numericURL: String { "http://\(configuration.peerIPv4):9080" }
	private var namedURL: String { "http://\(configuration.peerName):9080" }

	func run() async throws(any Error) {
		await checkBackgroundRejection()
		try await ProbeServices.withNode(configuration, hostname: "swift-proxy") { node in
			for kind in ProxyProtocol.allCases {
				guard try await checkRequests(node: node, protocol: kind) else { continue }
				try await checkSplitRouting(node: node, protocol: kind)
				try await checkReplacement(node: node, protocol: kind)
			}
			try await checkIsolation(primary: node)
			try await checkSuspension(node: node)
		}
	}

	private func record(
		_ name: String,
		_ passed: Bool,
		_ detail: String
	) async {
		await model.record(ProbeCheck(name: name, passed: passed, detail: detail))
	}

	/// Node-side evidence for an unreachable peer: self address, peer entry and state.
	private func diagnostics(_ node: TailscaleNode) async -> String {
		var parts: [String] = []
		do {
			try await parts.append("self=\(node.ipv4Address())")
			let peer = try await node.peer(tailnetIP: IPAddress(configuration.peerIPv4))
			parts.append("peer=\(peer.map { "\($0)" } ?? "absent")")
			try await parts.append("routes=\(node.peers(routingTo: IPAddress(configuration.peerIPv4)).count)")
		} catch {
			parts.append("query failed: \(error)")
		}
		await parts.append("state=\(node.state)")
		// Bypass URLSession and the proxy: one HTTP request over a node TCP stream.
		let peerIPv4 = configuration.peerIPv4
		do {
			let raw = try await withThrowingTaskGroup(of: String.self) { group in
				group.addTask {
					try await node.withTCPConnection(to: peerIPv4, port: 9080) {
						(stream: borrowing TCPStream) async throws(NodeError) -> String in
						try await stream.writeAll(Array("GET /probe HTTP/1.0\r\nHost: raw\r\n\r\n".utf8))
						return try await String(decoding: (stream.receive() ?? []).prefix(40), as: UTF8.self)
					}
				}
				group.addTask {
					try await clock.sleep(for: .seconds(10))
					return "timed out"
				}
				let first = try await group.next() ?? "no result"
				group.cancelAll()
				return first
			}
			parts.append("raw-tcp=\(raw.debugDescription)")
		} catch {
			parts.append("raw-tcp failed: \(error)")
		}
		return parts.joined(separator: " ")
	}

	private func checkBackgroundRejection() async {
		let configuration = URLSessionConfiguration.background(withIdentifier: "swift_tailscale.probe.background")
		let address: SocketAddress
		do {
			// The listener is never bound; any valid loopback address reaches the session check.
			address = try SocketAddress(ipAddress: "127.0.0.1", port: 1)
		} catch {
			await record("background-session-rejected", false, "\(error)")
			return
		}
		guard let endpoint = ProxyEndpoint(proxy: LocalProxy(protocol: .httpConnect), at: address) else {
			await record("background-session-rejected", false, "loopback endpoint refused")
			return
		}
		do throws(URLSessionProxyError) {
			try configuration.useTailscaleProxy(endpoint)
			await record("background-session-rejected", false, "configuration accepted")
		} catch {
			await record("background-session-rejected", error == .backgroundSessionUnsupported, "\(error)")
		}
	}

	/// Polls until the peer answers through this session; peers can appear after authorization.
	private func waitUntilReachable(
		_ session: URLSession,
		_ url: String
	) async throws(any Error) -> Int {
		let deadline = clock.now.advanced(by: .seconds(45))
		var attempts = 0
		var last = "no attempt"
		while clock.now < deadline {
			attempts += 1
			do {
				_ = try await session.response(url)
				return attempts
			} catch {
				// The peer or its route may not be installed yet; retry until the deadline.
				last = "\(error)"
				try await clock.sleep(for: .milliseconds(500))
			}
		}
		throw ProbeFailure.unreachable("\(url) (last error: \(last))")
	}

	/// Returns false when the peer never became reachable through this protocol.
	private func checkRequests(
		node: TailscaleNode,
		protocol kind: ProxyProtocol
	) async throws(any Error) -> Bool {
		let prefix = "\(kind)"
		return try await ProbeServices.withProxy(node: node, protocol: kind) { _, endpoint in
			let session = try URLSession.probe(through: endpoint)
			defer { session.invalidateAndCancel() }
			do {
				let attempts = try await waitUntilReachable(session, "\(numericURL)/probe")
				await record("\(prefix)-reachable", true, "\(attempts) attempt(s)")
			} catch {
				// Record node-side evidence and continue with the next protocol.
				await record("\(prefix)-reachable", false, "\(error); \(diagnostics(node))")
				return false
			}

			let ipv6 = "[\(configuration.peerIPv6)]:9080"
			for (name, authority) in [
				("numeric-ipv4", "\(configuration.peerIPv4):9080"), ("numeric-ipv6", ipv6),
				("magicdns-http", "\(configuration.peerName):9080"),
			] {
				await probe("\(prefix)-\(name)") {
					let (data, response) = try await session.response("http://\(authority)/probe")
					let body = String(decoding: data, as: UTF8.self)
					let host = response.value(forHTTPHeaderField: "X-Original-Host") ?? ""
					return (body == "stage17-fixture" && host == authority, "body=\(body) host=\(host)")
				}
			}
			await probe("\(prefix)-trusted-https") {
				let body = try await session.text("https://\(configuration.peerName):9443/probe")
				return (body == "stage17-fixture", "body=\(body)")
			}
			do {
				_ = try await session.response("https://\(configuration.peerIPv4):9443/probe")
				await record("\(prefix)-wrong-host-rejected", false, "request succeeded")
			} catch {
				await record(
					"\(prefix)-wrong-host-rejected",
					error.isCertificateRejection,
					"\(error.urlErrorCode.map { "\($0.rawValue)" } ?? "\(error)")"
				)
			}
			await probe("\(prefix)-stream-1mib") {
				let data = try await session.response("\(namedURL)/bytes").data
				return (data.isFixturePayload, "\(data.count) bytes")
			}
			await probe("\(prefix)-https-1mib") {
				let data = try await session.response("https://\(configuration.peerName):9443/bytes").data
				return (data.isFixturePayload, "\(data.count) bytes")
			}
			await probe("\(prefix)-concurrent-4x1mib") {
				let valid = try await withThrowingTaskGroup(of: Bool.self) { group in
					for _ in 0..<4 {
						group.addTask { try await session.response("\(namedURL)/bytes").data.isFixturePayload }
					}
					return try await group.reduce(0) { $0 + ($1 ? 1 : 0) }
				}
				return (valid == 4, "\(valid)/4 valid")
			}
			try await checkCancellation(session: session, prefix: prefix)
			try await checkSiblingInvalidation(endpoint: endpoint, prefix: prefix)
			await checkPath(session: session, name: "\(prefix)-path")
			return true
		}
	}

	private func probe(
		_ name: String,
		_ body: () async throws(any Error) -> (Bool, String)
	) async {
		do {
			let (passed, detail) = try await body()
			await record(name, passed, detail)
		} catch {
			await record(name, false, "\(error)")
		}
	}

	private func checkCancellation(
		session: URLSession,
		prefix: String
	) async throws(any Error) {
		let connect = await outcome {
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask { _ = try await session.response("\(namedURL)/bytes") }
				group.cancelAll()
				try await group.waitForAll()
			}
		}
		await record(
			"\(prefix)-cancel-connect",
			connect?.isCancellation ?? false,
			"\(connect.map { "\($0)" } ?? "completed")"
		)

		let (opened, signal) = AsyncStream<Void>.makeStream()
		let streaming = await outcome {
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					defer { signal.finish() }
					var iterator = try await session.openStream("\(namedURL)/bytes", readingFirst: 16_384)
					signal.yield()
					// Hold the open response until cancelled, then drop it mid-body.
					try await clock.sleep(for: .seconds(30))
					_ = try await iterator.next()
				}
				for await _ in opened { break }
				group.cancelAll()
				try await group.waitForAll()
			}
		}
		await record(
			"\(prefix)-cancel-streaming",
			streaming?.isCancellation ?? false,
			"\(streaming.map { "\($0)" } ?? "completed")"
		)
		await probe("\(prefix)-after-cancellation") {
			let data = try await session.response("\(namedURL)/bytes").data
			return (data.isFixturePayload, "\(data.count) bytes")
		}
	}

	private func outcome(_ body: () async throws(any Error) -> Void) async -> (any Error)? {
		do {
			try await body()
			return nil
		} catch {
			return error
		}
	}

	private func checkSiblingInvalidation(
		endpoint: ProxyEndpoint,
		prefix: String
	) async throws(any Error) {
		let first = try URLSession.probe(through: endpoint)
		let sibling = try URLSession.probe(through: endpoint)
		defer { sibling.invalidateAndCancel() }
		let (opened, signal) = AsyncStream<Void>.makeStream()
		let interrupted = await outcome {
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					defer { signal.finish() }
					var iterator = try await first.openStream("\(namedURL)/bytes", readingFirst: 16_384)
					signal.yield()
					while try await iterator.next() != nil {}
				}
				for await _ in opened { break }
				first.invalidateAndCancel()
				try await group.waitForAll()
			}
		}
		// Creating a task on an invalidated session raises an Objective-C exception,
		// so only the interrupted stream and the surviving sibling are observed.
		await probe("\(prefix)-sibling-survives-invalidation") {
			let body = try await sibling.text("\(namedURL)/probe")
			let cancelled = interrupted?.isCancellation ?? false
			return (
				body == "stage17-fixture" && cancelled, "open stream: \(interrupted.map { "\($0)" } ?? "completed")"
			)
		}
	}

	private func checkSplitRouting(
		node: TailscaleNode,
		protocol kind: ProxyProtocol
	) async throws(any Error) {
		let prefix = "\(kind)-split"
		try await ProbeServices.withProxy(node: node, protocol: kind) { _, endpoint in
			let session = try URLSession.probe(
				through: endpoint,
				matchingDomains: [configuration.peerName],
				requestTimeout: 5
			)
			defer { session.invalidateAndCancel() }
			_ = try await waitUntilReachable(session, "\(namedURL)/probe")
			await probe("\(prefix)-matched-domain") {
				let body = try await session.text("\(namedURL)/probe")
				return (body == "stage17-fixture", "body=\(body)")
			}
			await probe("\(prefix)-unmatched-os-route") {
				let body = try await session.text(configuration.osURL)
				return (body == "os-route", "body=\(body)")
			}
			let unrouted = await outcome { _ = try await session.response("\(numericURL)/probe") }
			await record(
				"\(prefix)-unmatched-tailnet-not-proxied",
				unrouted != nil,
				"\(unrouted.map { "\($0)" } ?? "request succeeded")"
			)
		}
	}

	private func checkReplacement(
		node: TailscaleNode,
		protocol kind: ProxyProtocol
	) async throws(any Error) {
		let prefix = "\(kind)-replacement"
		let (stopped, streamOutcome) = try await ProbeServices.withProxy(node: node, protocol: kind) {
			proxy,
			endpoint in
			let session = try URLSession.probe(through: endpoint)
			defer { session.invalidateAndCancel() }
			_ = try await waitUntilReachable(session, "\(namedURL)/probe")
			let (opened, signal) = AsyncStream<Void>.makeStream()
			let streamOutcome = await outcome {
				try await withThrowingTaskGroup(of: Void.self) { group in
					group.addTask {
						defer { signal.finish() }
						var iterator = try await session.openStream("\(namedURL)/bytes", readingFirst: 16_384)
						signal.yield()
						while try await iterator.next() != nil {}
					}
					for await _ in opened { break }
					await proxy.shutdown()
					try await group.waitForAll()
				}
			}
			let afterStop = await outcome { _ = try await session.response("\(namedURL)/probe") }
			return (afterStop.map { "\($0)" }, streamOutcome.map { "\($0)" } ?? "completed")
		}
		await record(
			"\(prefix)-stopped-proxy-rejects",
			stopped != nil,
			"waiting stream: \(streamOutcome); later request: \(stopped ?? "succeeded")"
		)
		try await ProbeServices.withProxy(node: node, protocol: kind) { _, endpoint in
			let session = try URLSession.probe(through: endpoint)
			defer { session.invalidateAndCancel() }
			await probe("\(prefix)-recovered") {
				let attempts = try await waitUntilReachable(session, "\(namedURL)/probe")
				return (true, "\(attempts) attempt(s)")
			}
		}
	}

	/// Two independent nodes and proxies; the peer reports each caller's hostname.
	private func checkIsolation(primary: TailscaleNode) async throws(any Error) {
		try await ProbeServices.withNode(configuration, hostname: "swift-proxy-b") { secondary in
			try await ProbeServices.withProxy(node: primary, protocol: .httpConnect) { _, first in
				try await ProbeServices.withProxy(node: secondary, protocol: .socks5) { _, second in
					let a = try URLSession.probe(through: first)
					let b = try URLSession.probe(through: second)
					defer {
						a.invalidateAndCancel()
						b.invalidateAndCancel()
					}
					_ = try await waitUntilReachable(a, "\(namedURL)/probe")
					_ = try await waitUntilReachable(b, "\(namedURL)/probe")
					await probe("workspace-isolation") {
						async let fromA = a.text("\(namedURL)/whoami")
						async let fromB = b.text("\(namedURL)/whoami")
						let (nameA, nameB) = try await (fromA, fromB)
						return (nameA == "swift-proxy" && nameB == "swift-proxy-b", "a=\(nameA) b=\(nameB)")
					}
				}
			}
		}
	}

	private func checkPath(
		session: URLSession,
		name: String
	) async {
		let deadline = clock.now.advanced(by: .seconds(30))
		var observed = "unobserved"
		while clock.now < deadline {
			do {
				observed = try await session.text("\(namedURL)/path")
				if observed == configuration.scenario { break }
				try await clock.sleep(for: .seconds(1))
			} catch {
				observed = "\(error)"
				break
			}
		}
		await record(
			name,
			observed == configuration.scenario,
			"observed=\(observed) expected=\(configuration.scenario)"
		)
	}

	/// Keeps one node, proxy and session across a runner-driven background/foreground cycle.
	private func checkSuspension(node: TailscaleNode) async throws(any Error) {
		try await ProbeServices.withProxy(node: node, protocol: .httpConnect) { _, endpoint in
			let session = try URLSession.probe(through: endpoint)
			defer { session.invalidateAndCancel() }
			_ = try await waitUntilReachable(session, "\(namedURL)/probe")
			await model.advance(to: "awaiting-background")
			try await model.waitFor(.background)
			let backgrounded = clock.now
			await model.advance(to: "backgrounded")
			try await model.waitFor(.active)
			await model.advance(to: "resumed")
			let away = backgrounded.duration(to: clock.now)
			let started = clock.now
			do {
				let attempts = try await waitUntilReachable(session, "\(namedURL)/probe")
				await record(
					"resume-same-session",
					true,
					"away \(away); \(attempts) attempt(s), recovered in \(started.duration(to: clock.now))"
				)
			} catch {
				await record("resume-same-session", false, "away \(away); \(error)")
			}
			await checkPath(session: session, name: "resume-path")
		}
	}
}
