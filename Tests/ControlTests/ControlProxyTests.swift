// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The applicable rows of tailscale.com 6a92f86aceb2 control/controlhttp
// http_test.go TestControlHTTP (socks5, http_to_http, http_to_https): the
// control connection reaches the server only through the configured proxy.
// Swift dials the control URL's own scheme rather than Go's port 80 attempt
// with a 443 fallback, so the "any" rows reduce to these.
@testable import ControlNative
import Keys
import NIOCore
import NIOPosix
import NIOSSL
import Synchronization
import Testing

@testable import Control

@Suite("Control connections through proxies", .timeLimit(.minutes(1)))
struct ControlProxyTests {
	static func proxies(_ environment: [String: String]) -> ProxyConfiguration {
		ProxyConfiguration(environment: environment)
	}

	@Test("Route selection follows tshttpproxy for the URL, then ALL_PROXY for the dialed host")
	func routes() throws {
		let https = try ControlEndpoint("https://control.example/")
		let http = try ControlEndpoint("http://control.example:8080/")
		let connect = Self.proxies(["HTTPS_PROXY": "http://user:pass@proxy.example:3128"])
		guard
			case .tunnel(let proxy, .connect(let target, let authorization)) =
				ControlSocket.route(endpoint: https, address: nil, proxies: connect)
		else {
			Issue.record("https control did not use CONNECT")
			return
		}
		#expect(proxy.host == "proxy.example")
		#expect(target == "control.example:443")
		#expect(authorization == "Basic dXNlcjpwYXNz")
		// HTTPS_PROXY does not apply to an http URL; HTTP_PROXY forwards it.
		guard case .direct = ControlSocket.route(endpoint: http, address: nil, proxies: connect) else {
			Issue.record("HTTPS_PROXY applied to an http URL")
			return
		}
		let forward = Self.proxies(["HTTP_PROXY": "proxy.example:3128"])
		guard case .forward(let forwarding) = ControlSocket.route(endpoint: http, address: nil, proxies: forward) else {
			Issue.record("http control did not use the forwarding proxy")
			return
		}
		#expect(forwarding.host == "proxy.example" && forwarding.effectivePort == 3128)
		// NO_PROXY and loopback names bypass HTTP proxies.
		let bypass = Self.proxies(["HTTPS_PROXY": "http://proxy.example", "NO_PROXY": ".example"])
		guard case .direct = ControlSocket.route(endpoint: https, address: nil, proxies: bypass),
			case .direct = try ControlSocket.route(
				endpoint: ControlEndpoint("https://localhost:8443/"),
				address: nil,
				proxies: connect
			)
		else {
			Issue.record("NO_PROXY or localhost used a proxy")
			return
		}
		// A literal IPv6 host is bracketed in the CONNECT target.
		guard
			case .tunnel(_, .connect(let literal, _)) = try ControlSocket.route(
				endpoint: ControlEndpoint("https://[2001:db8::1]:8443/"),
				address: nil,
				proxies: connect
			)
		else {
			Issue.record("IPv6 control did not use CONNECT")
			return
		}
		#expect(literal == "[2001:db8::1]:8443")
	}

	@Test("ALL_PROXY dials the URL host, or the dial plan's address, through SOCKS5")
	func socksRoutes() throws {
		let endpoint = try ControlEndpoint("https://control.example/")
		let socks = Self.proxies(["ALL_PROXY": "socks5://u:p@127.0.0.1:1080"])
		guard
			case .tunnel(_, .socks5(let host, let port, let username, let password)) =
				ControlSocket.route(endpoint: endpoint, address: nil, proxies: socks)
		else {
			Issue.record("ALL_PROXY was not used")
			return
		}
		#expect(host == "control.example" && port == 443 && username == "u" && password == "p")
		let planned = try SocketAddress(ipAddress: "192.0.2.7", port: 443)
		guard
			case .tunnel(_, .socks5(let address, _, _, _)) =
				ControlSocket.route(endpoint: endpoint, address: planned, proxies: socks)
		else {
			Issue.record("ALL_PROXY was not used for the planned address")
			return
		}
		#expect(address == "192.0.2.7")
		// An HTTP proxy for the URL wins, as Go's transport proxies before dialing.
		let both = Self.proxies(["HTTPS_PROXY": "http://proxy.example", "ALL_PROXY": "socks5://127.0.0.1:1080"])
		guard case .tunnel(_, .connect) = ControlSocket.route(endpoint: endpoint, address: nil, proxies: both) else {
			Issue.record("ALL_PROXY replaced the HTTP proxy")
			return
		}
		let bypassed = Self.proxies(["ALL_PROXY": "socks5://127.0.0.1:1080", "NO_PROXY": "control.example"])
		guard case .direct = ControlSocket.route(endpoint: endpoint, address: nil, proxies: bypassed) else {
			Issue.record("NO_PROXY did not bypass SOCKS")
			return
		}
	}

	@Test("An IP-literal https URL is refused through a tunnel instead of losing its IP identity check")
	func literalTLSThroughTunnel() async throws {
		let endpoint = try ControlEndpoint("https://192.0.2.7/")
		let attempt = ControlConnectionAttempt()
		await #expect(throws: RegistrationError.invalidURL) {
			_ = try await ControlSocket.connect(
				endpoint: endpoint,
				address: nil,
				trustRoots: .default,
				proxies: Self.proxies(["ALL_PROXY": "socks5://127.0.0.1:9"]),
				attempt: attempt,
				clock: ControlManualClock()
			) { _, _ in () }
		}
	}

	/// One accepted connection standing in for the proxy; `serve` sees its bytes.
	static func withProxy(
		client: @escaping @Sendable (Int) async throws -> Void,
		serve: (inout Peer) async throws -> Void
	) async throws {
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
				}
			}
		let port = try #require(listener.channel.localAddress?.port)
		try await listener.executeThenClose { inbound in
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					// The proxy closes after checking the request; the client's
					// own outcome is checked by the caller where it matters.
					try? await client(port)
				}
				var connections = inbound.makeAsyncIterator()
				let connection = try #require(try await connections.next())
				try await connection.executeThenClose { input, output in
					var peer = Peer(input: input.makeAsyncIterator(), output: output)
					try await serve(&peer)
				}
				try await group.waitForAll()
			}
		}
	}

	struct Peer {
		var input: NIOAsyncChannelInboundStream<ByteBuffer>.AsyncIterator
		let output: NIOAsyncChannelOutboundWriter<ByteBuffer>
		var pending: [UInt8] = []

		mutating func read(count: Int, isolation: isolated (any Actor)? = #isolation) async throws -> [UInt8] {
			while pending.count < count {
				guard let bytes = try await input.next(isolation: isolation) else { throw ChannelError.eof }
				pending += bytes.readableBytesView
			}
			defer { pending.removeFirst(count) }
			return Array(pending.prefix(count))
		}

		/// Bytes through the end of an HTTP header block.
		mutating func readHead(isolation: isolated (any Actor)? = #isolation) async throws -> String {
			while true {
				if let end = pending.firstRange(of: Array("\r\n\r\n".utf8)) {
					defer { pending.removeSubrange(..<end.upperBound) }
					return String(decoding: pending[..<end.upperBound], as: UTF8.self)
				}
				guard let bytes = try await input.next(isolation: isolation) else { throw ChannelError.eof }
				pending += bytes.readableBytesView
			}
		}

		func write(_ bytes: [UInt8]) async throws {
			try await output.write(ByteBuffer(bytes: bytes))
		}
	}

	static func upgrade(endpoint: ControlEndpoint, proxies: ProxyConfiguration) async throws {
		let attempt = ControlConnectionAttempt()
		try await withTaskCancellationHandler {
			let upgraded = try await ControlSocket.connect(
				endpoint: endpoint,
				address: nil,
				trustRoots: .default,
				proxies: proxies,
				attempt: attempt,
				clock: ControlManualClock()
			) { channel, target in
				try ControlHTTPUpgrade.install(
					on: channel,
					authority: endpoint.authority,
					target: target,
					initiation: "test"
				)
			}
			_ = try await upgraded.get()
		} onCancel: {
			attempt.cancel()
		}
	}

	@Test("http_to_https: CONNECT with Basic credentials, then TLS to the control name")
	func connectTunnel() async throws {
		let endpoint = try ControlEndpoint("https://control.example/")
		try await Self.withProxy { port in
			try await Self.upgrade(
				endpoint: endpoint,
				proxies: Self.proxies(["HTTPS_PROXY": "http://user:pass@127.0.0.1:\(port)"])
			)
		} serve: { peer in
			let request = try await peer.readHead()
			#expect(
				request
					== "CONNECT control.example:443 HTTP/1.1\r\nHost: control.example:443\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n"
			)
			try await peer.write(Array("HTTP/1.1 200 Connection established\r\n\r\n".utf8))
			// A TLS handshake record whose ClientHello names the control host.
			let record = try await peer.read(count: 5)
			#expect(record[0] == 0x16)
			let hello = try await peer.read(count: Int(record[3]) << 8 | Int(record[4]))
			#expect(hello.firstRange(of: Array("control.example".utf8)) != nil)
		}
	}

	@Test("http_to_http: the upgrade and key requests go to the proxy in absolute form")
	func forwardingProxy() async throws {
		let endpoint = try ControlEndpoint("http://control.example/")
		let proxies: @Sendable (Int) -> ProxyConfiguration = { port in
			Self.proxies(["HTTP_PROXY": "http://user:pass@127.0.0.1:\(port)"])
		}
		try await Self.withProxy { port in
			try await Self.upgrade(endpoint: endpoint, proxies: proxies(port))
		} serve: { peer in
			let request = try await peer.readHead()
			#expect(request.hasPrefix("POST http://control.example/ts2021 HTTP/1.1\r\n"))
			#expect(request.contains("\r\nHost: control.example\r\n"))
			#expect(request.contains("\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n"))
			#expect(request.contains("\r\nX-Tailscale-Handshake: test\r\n"))
		}
		let key = "mkey:" + String(repeating: "0", count: 63) + "1"
		let fetched = Mutex<MachinePublicKey?>(nil)
		try await Self.withProxy { port in
			let attempt = ControlConnectionAttempt()
			defer { attempt.cancel() }
			let value = try await ControlKeyFetch.fetch(
				endpoint: endpoint,
				address: nil,
				trustRoots: .default,
				proxies: proxies(port),
				attempt: attempt,
				clock: ControlManualClock()
			)
			fetched.withLock { $0 = value }
		} serve: { peer in
			let request = try await peer.readHead()
			#expect(
				request.hasPrefix("GET http://control.example/key?v=\(CapabilityVersion.current.rawValue) HTTP/1.1\r\n")
			)
			#expect(request.contains("\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n"))
			let body = #"{"publicKey":"\#(key)"}"#
			try await peer.write(
				Array("HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)".utf8)
			)
		}
		#expect(fetched.withLock { $0?.description } == key)
	}

	@Test("An all-zero control key is refused, as Go's 'no noise key' check")
	func zeroControlKey() async throws {
		let endpoint = try ControlEndpoint("http://control.example/")
		let proxies: @Sendable (Int) -> ProxyConfiguration = { port in
			Self.proxies(["HTTP_PROXY": "http://127.0.0.1:\(port)"])
		}
		for body in [#"{"publicKey":"mkey:\#(String(repeating: "0", count: 64))"}"#, #"{"publicKey":null}"#] {
			let refused = Mutex(false)
			try await Self.withProxy { port in
				let attempt = ControlConnectionAttempt()
				defer { attempt.cancel() }
				do {
					_ = try await ControlKeyFetch.fetch(
						endpoint: endpoint,
						address: nil,
						trustRoots: .default,
						proxies: proxies(port),
						attempt: attempt,
						clock: ControlManualClock()
					)
				} catch {
					refused.withLock { $0 = true }
				}
			} serve: { peer in
				_ = try await peer.readHead()
				try await peer.write(
					Array(
						"HTTP/1.1 200 OK\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)".utf8
					)
				)
			}
			#expect(refused.withLock { $0 }, "\(body)")
		}
	}

	@Test("socks5: RFC 1929 credentials and a domain CONNECT, then the origin-form upgrade")
	func socksTunnel() async throws {
		let endpoint = try ControlEndpoint("http://control.example:8080/")
		try await Self.withProxy { port in
			try await Self.upgrade(
				endpoint: endpoint,
				proxies: Self.proxies(["ALL_PROXY": "socks5://u:p@127.0.0.1:\(port)"])
			)
		} serve: { peer in
			#expect(try await peer.read(count: 4) == [5, 2, 0, 2])
			try await peer.write([5, 2])
			#expect(try await peer.read(count: 5) == [1, 1, UInt8(ascii: "u"), 1, UInt8(ascii: "p")])
			try await peer.write([1, 0])
			let name = Array("control.example".utf8)
			#expect(
				try await peer.read(count: 7 + name.count) == [5, 1, 0, 3, UInt8(name.count)] + name + [0x1f, 0x90]
			)
			try await peer.write([5, 0, 0, 1, 0, 0, 0, 0, 0, 0])
			let request = try await peer.readHead()
			#expect(request.hasPrefix("POST /ts2021 HTTP/1.1\r\n"))
			#expect(request.contains("\r\nHost: control.example:8080\r\n"))
			#expect(!request.contains("Proxy-Authorization"))
		}
	}
}
