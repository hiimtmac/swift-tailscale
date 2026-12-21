// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import Control
@testable import ControlNative
import NIOHTTP1
import Testing

// Expected values were produced by the pinned Go toolchain (tailscale Go 1.27,
// the reference's) running time.ParseDuration and net/http.ReadRequest on
// the same inputs; the toolchain ships without its own test sources.

@Suite("time.ParseDuration (pinned Go output)")
struct GoDurationTests {
	static let valid: [(String, Int64)] = [
		("0", 0), ("5s", 5_000_000_000), ("30s", 30_000_000_000), ("1478s", 1_478_000_000_000),
		("-5s", -5_000_000_000), ("+5s", 5_000_000_000), ("-0", 0), ("+0", 0), ("5.0s", 5_000_000_000),
		("5.6s", 5_600_000_000), ("5.s", 5_000_000_000), (".5s", 500_000_000), ("1.0s", 1_000_000_000),
		("1.00s", 1_000_000_000), ("1.004s", 1_004_000_000), ("1.0040s", 1_004_000_000),
		("100.00100s", 100_001_000_000), ("10ns", 10), ("11us", 11_000), ("12µs", 12_000), ("12μs", 12_000),
		("13ms", 13_000_000), ("14s", 14_000_000_000), ("15m", 900_000_000_000), ("16h", 57_600_000_000_000),
		("3h30m", 12_600_000_000_000), ("10.5s4m", 250_500_000_000), ("-2m3.4s", -123_400_000_000),
		("1h2m3s4ms5us6ns", 3_723_004_005_006), ("39h9m14.425s", 140_954_425_000_000),
		("52763797000ns", 52_763_797_000), ("0.3333333333333333333h", 1_200_000_000_000),
		("9007199254740993ns", 9_007_199_254_740_993), ("9223372036854775807ns", Int64.max),
		("9223372036854775.807us", Int64.max), ("9223372036s854ms775us807ns", Int64.max),
		("-9223372036854775808ns", Int64.min), ("-9223372036854775.808us", Int64.min),
		("-9223372036s854ms775us808ns", Int64.min), ("-2562047h47m16.854775808s", Int64.min),
		("0.100000000000000000000h", 360_000_000_000), ("0.830103483285477580700h", 2_988_372_539_827),
	]

	static let invalid = [
		"", "3", "-", "s", ".", "-.", ".s", "+.s", "1d", "\u{85}\u{85}", "\u{FF}ff", "hello \u{FF}ff world",
		"9223372036854775810ns", "9223372036854775808ns", "-9223372036854775809ns", "3000000h",
		"9223372036854775808s",
	]

	@Test("valid", arguments: valid)
	func parses(text: String, nanoseconds: Int64) {
		#expect(GoDuration.parse(text) == .nanoseconds(nanoseconds))
	}

	@Test("invalid", arguments: invalid)
	func rejects(text: String) {
		#expect(GoDuration.parse(text) == nil)
	}
}

@Suite("net/http.ReadRequest for c2n payloads (pinned Go output)")
struct C2NRequestTests {
	struct Parsed: Sendable, CustomStringConvertible {
		let raw: String
		let method: String
		let path: String
		let query: String?
		let body: String
		var description: String { raw.debugDescription }
	}

	static let accepted: [Parsed] = [
		// Go's req.Write output for testcontrol's SendC2N of TestC2NPingRequest.
		.init(
			raw: "POST /echo HTTP/1.1\r\nHost: \r\nUser-Agent: Go-http-client/1.1\r\nContent-Length: 3\r\n\r\nabc",
			method: "POST",
			path: "/echo",
			query: nil,
			body: "abc"
		),
		.init(
			raw: "GET /vip-services HTTP/1.1\r\nHost: unused\r\n\r\n",
			method: "GET",
			path: "/vip-services",
			query: nil,
			body: ""
		),
		.init(
			raw: "GET http://unused/debug/netmap?a=b%20c HTTP/1.1\r\n\r\n",
			method: "GET",
			path: "/debug/netmap",
			query: "a=b%20c",
			body: ""
		),
		.init(raw: "GET /a%20b?x=1 HTTP/1.1\nHost: h\n\n", method: "GET", path: "/a b", query: "x=1", body: ""),
		.init(
			raw:
				"POST /echo HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nTrailer: x\r\n\r\n",
			method: "POST",
			path: "/echo",
			query: nil,
			body: "abcde"
		),
		.init(
			raw: "POST /echo HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 9\r\n\r\n1\r\nz\r\n0\r\n\r\n",
			method: "POST",
			path: "/echo",
			query: nil,
			body: "z"
		),
		.init(
			raw: "POST /echo HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 3\r\n\r\nabc",
			method: "POST",
			path: "/echo",
			query: nil,
			body: "abc"
		),
		.init(raw: "GET /echo HTTP/1.1\r\nBad Name: x\r\n\r\n", method: "GET", path: "/echo", query: nil, body: ""),
		// Go hands the handler "abc" and then an unexpected EOF, which /echo ignores.
		.init(
			raw: "POST /echo HTTP/1.1\r\nContent-Length: 5\r\n\r\nabc",
			method: "POST",
			path: "/echo",
			query: nil,
			body: "abc"
		),
	]

	static let refused: [(String, C2NRequestError)] = [
		("POST /echo HTTP/1.1\r\nContent-Length: 3\r\nContent-Length: 4\r\n\r\nabcd", .malformedContentLength),
		("POST /echo HTTP/1.1\r\nContent-Length: -1\r\n\r\n", .malformedContentLength),
		("POST /echo HTTP/1.1\r\nContent-Length: +3\r\n\r\nabc", .malformedContentLength),
		("POST /echo HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n", .unsupportedTransferEncoding),
		("GET echo HTTP/1.1\r\n\r\n", .malformedRequestLine),
		("GET /echo HTTP/1.1 extra\r\n\r\n", .malformedRequestLine),
		("GET /echo\r\n\r\n", .malformedRequestLine),
		("G(T /echo HTTP/1.1\r\n\r\n", .malformedRequestLine),
		("GET /echo HTTP/11\r\n\r\n", .malformedRequestLine),
		("GET /echo HTTP/1.1\r\n Folded: x\r\n\r\n", .malformedHeader),
		("GET /echo HTTP/1.1\r\nNo-Colon\r\n\r\n", .malformedHeader),
		("GET /echo HTTP/1.1\r\n", .truncated),
		("", .truncated),
	]

	@Test("accepted", arguments: accepted)
	func parses(_ expected: Parsed) throws {
		let request = try C2NRequest(parsing: Array(expected.raw.utf8))
		#expect(request.method == expected.method)
		#expect(request.path == expected.path)
		#expect(request.query == expected.query)
		#expect(request.body == Array(expected.body.utf8))
	}

	@Test("refused", arguments: refused)
	func refuses(raw: String, error: C2NRequestError) {
		#expect(throws: error) { try C2NRequest(parsing: Array(raw.utf8)) }
	}

	@Test("Header values are trimmed and the handler timeout follows Go")
	func handlerTimeout() throws {
		let request = try C2NRequest(
			parsing: Array("POST /echo HTTP/1.1\r\nC2n-Handler-Timeout: 10s\r\nX:  padded  \r\n\r\n".utf8)
		)
		#expect(request.headers.first(name: "x") == "padded")
		#expect(request.handlerTimeout == .seconds(10))
		#expect(C2NRequest(method: "GET", path: "/").handlerTimeout == .seconds(60))
		// Go discards the parse error and keeps a zero timeout.
		#expect(
			C2NRequest(method: "GET", path: "/", headers: HTTPHeaders([("C2n-Handler-Timeout", "soon")])).handlerTimeout
				== .zero
		)
	}
}

@Suite("c2n responses and routing (ipn/ipnlocal/c2n.go)")
struct C2NRouterTests {
	@Test("Responses carry their exact length")
	func serialization() {
		let response = C2NResponse(
			status: 200,
			headers: HTTPHeaders([("Content-Type", "application/json")]),
			body: Array("{}".utf8)
		)
		#expect(
			String(decoding: response.serialized, as: UTF8.self)
				== "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
		)
		let error = C2NResponse.error("unknown c2n path", status: 400)
		#expect(
			String(decoding: error.serialized, as: UTF8.self)
				== "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\n"
				+ "X-Content-Type-Options: nosniff\r\nContent-Length: 17\r\n\r\nunknown c2n path\n"
		)
	}

	@Test("handleC2N: method and path, then path, then prefix, then 405 or 400")
	func matching() async {
		var router = C2NRouter.standard
		router.register("GET /status") { _ in C2NResponse(body: Array("get".utf8)) }
		router.register("/status") { _ in C2NResponse(body: Array("any".utf8)) }
		router.register("POST /only-post") { _ in C2NResponse() }
		router.registerPrefix("/debug/") { request in C2NResponse(body: Array(request.path.utf8)) }
		func body(_ method: String, _ path: String) async -> (Int, String) {
			let response = await router.handle(C2NRequest(method: method, path: path, body: Array("abc".utf8)))
			return (response.status, String(decoding: response.body, as: UTF8.self))
		}
		#expect(await body("POST", "/echo") == (200, "abc"))
		#expect(await body("GET", "/echo") == (200, "abc"))
		#expect(await body("GET", "/status") == (200, "get"))
		#expect(await body("DELETE", "/status") == (200, "any"))
		#expect(await body("GET", "/debug/x/y") == (200, "/debug/x/y"))
		#expect(await body("GET", "/only-post") == (405, "bad method\n"))
		#expect(await body("GET", "/vip-services") == (400, "unknown c2n path\n"))
	}

	@Test("Replies go to the URL's path with its host as Host")
	func replyTarget() {
		func target(_ url: String) -> [String]? { C2NReplyTarget(url).map { [$0.host, $0.path] } }
		#expect(target("https://unused/c2n/token") == ["unused", "/c2n/token"])
		#expect(target("http://[fd7a::1]:8080/c2n?x=1") == ["[fd7a::1]:8080", "/c2n?x=1"])
		#expect(target("HTTPS://control") == ["control", "/"])
		#expect(C2NReplyTarget("/c2n/token") == nil)
		#expect(C2NReplyTarget("ftp://control/c2n") == nil)
	}

	@Test("The handler deadline cancels a handler that is still running")
	func deadline() async throws {
		let clock = ControlManualClock()
		let router = {
			var router = C2NRouter()
			router.register("/slow") { _ in
				try? await clock.sleep(for: .seconds(3600))
				return C2NResponse(body: Array((Task.isCancelled ? "cancelled" : "finished").utf8))
			}
			return router
		}()
		let request = C2NRequest(method: "GET", path: "/slow", headers: HTTPHeaders([("C2n-Handler-Timeout", "10s")]))
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				let response = await ControlLifecycle.serve(request, router: router, clock: clock)
				#expect(response.body == Array("cancelled".utf8))
			}
			#expect(await clock.waitForSleepers(2))
			await clock.advance(by: .seconds(9))
			#expect(await clock.pendingSleepCount == 2)
			await clock.advance(by: .seconds(1))
			try await group.waitForAll()
		}
		// An invalid timeout is zero, as in Go: the handler starts cancelled.
		let expired = C2NRequest(method: "GET", path: "/slow", headers: HTTPHeaders([("C2n-Handler-Timeout", "x")]))
		#expect(await ControlLifecycle.serve(expired, router: router, clock: clock).body == Array("cancelled".utf8))
	}
}

@Suite("c2n ping requests on the control lifecycle (control/controlclient/direct.go)", .timeLimit(.minutes(1)))
struct C2NLifecycleTests {
	@Test("Each new c2n URL is answered once; repeats, other types and malformed requests are not")
	func answers() async throws {
		let clock = ControlManualClock()
		let (responses, feed) = AsyncStream<MapResponse>.makeStream()
		let (posts, posted) = AsyncStream<(String, [UInt8])>.makeStream()
		let session = C2NTestSession(responses: responses, posted: posted)
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .seconds(3600) })
		func ping(
			_ url: String,
			_ types: [PingType] = [.c2n],
			_ payload: String = "POST /echo HTTP/1.1\r\nContent-Length: 3\r\n\r\nabc",
			keepAlive: Bool = false
		) -> MapResponse {
			var request = PingRequest()
			request.url = url
			request.types = types
			request.payload = Array(payload.utf8)
			var response = MapResponse()
			response.keepAlive = keepAlive
			response.pingRequest = request
			return response
		}
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: ControlLifecycleError.cancelled) {
					try await lifecycle.run(
						clock: clock,
						connect: { () throws(RegistrationError) in session },
						onUpdate: { _ in true }
					)
				}
			}
			var received: [String: String] = [:]
			var iterator = posts.makeAsyncIterator()
			feed.yield(ping("https://unused/c2n/a", keepAlive: true))
			feed.yield(ping("https://unused/c2n/a"))
			feed.yield(ping(""))
			feed.yield(ping("https://unused/c2n/b", [.tsmp]))
			feed.yield(ping("https://unused/c2n/c", [.c2n], "garbage"))
			feed.yield(ping("https://unused/c2n/d", [.c2n], "GET /vip-services HTTP/1.1\r\n\r\n"))
			for _ in 0..<2 {
				let (url, bytes) = try #require(await iterator.next())
				received[url] = String(decoding: bytes, as: UTF8.self)
			}
			#expect(received["https://unused/c2n/a"] == "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc")
			#expect(received["https://unused/c2n/d"]?.hasPrefix("HTTP/1.1 400 Bad Request\r\n") == true)
			group.cancelAll()
		}
		// Every answer has finished with the lifecycle; nothing else was posted.
		#expect(await session.postCount == 2)
	}
}

private actor C2NTestSession: ControlSessionTransport {
	let responses: AsyncStream<MapResponse>
	let posted: AsyncStream<(String, [UInt8])>.Continuation
	var postCount = 0

	init(
		responses: AsyncStream<MapResponse>,
		posted: AsyncStream<(String, [UInt8])>.Continuation
	) {
		self.responses = responses
		self.posted = posted
	}

	func register(followup: String?) -> RegisterResponse {
		var response = RegisterResponse()
		response.machineAuthorized = true
		return response
	}

	func poll(
		request: MapRequest,
		onUpdate: @Sendable (MapResponse, NetmapSnapshot) async -> Bool
	) async throws(MapPollingError) {
		for await response in responses {
			guard await onUpdate(response, NetmapSnapshot()) else { return }
		}
		throw .cancelled
	}

	func postC2NResponse(
		_ response: [UInt8],
		to url: String
	) throws(RegistrationError) {
		postCount += 1
		posted.yield((url, response))
	}

	func update(request: MapRequest) {}

	func close() {}
}
