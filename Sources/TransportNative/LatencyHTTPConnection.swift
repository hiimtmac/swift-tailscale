// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOHTTP1

struct LatencyHTTPConnection: LatencyHTTPClient, ~Copyable {
	var input: NIOAsyncChannelInboundStream<HTTPClientResponsePart>.AsyncIterator
	let output: NIOAsyncChannelOutboundWriter<HTTPClientRequestPart>
	let hostname: String
	private var pendingBody = false

	init(
		input: NIOAsyncChannelInboundStream<HTTPClientResponsePart>,
		output: NIOAsyncChannelOutboundWriter<HTTPClientRequestPart>,
		hostname: String
	) {
		self.input = input.makeAsyncIterator()
		self.output = output
		self.hostname = hostname
	}

	mutating func prepare() async throws(NetworkCheckError) {
		do {
			while pendingBody {
				guard let part = try await input.next(isolation: #isolation) else {
					throw NetworkCheckError.io
				}
				switch part {
				case .end: pendingBody = false
				case .body: break
				case .head: throw NetworkCheckError.unexpected
				}
			}
		} catch {
			throw Task.isCancelled ? .cancelled : .io
		}
	}

	mutating func headers() async throws(NetworkCheckError) -> Int {
		do {
			let head = HTTPRequestHead(
				version: .http1_1,
				method: .GET,
				uri: "/derp/latency-check",
				headers: HTTPHeaders([("Host", hostname)])
			)
			try await output.write(contentsOf: [.head(head), .end(nil)])
			while let part = try await input.next(isolation: #isolation) {
				if case .head(let response) = part {
					// Skip informational responses; 101 is not a latency response.
					if response.status.code < 200, response.status.code != 101 { continue }
					pendingBody = true
					return Int(response.status.code)
				}
			}
			throw NetworkCheckError.io
		} catch {
			throw Task.isCancelled ? .cancelled : .io
		}
	}
}
