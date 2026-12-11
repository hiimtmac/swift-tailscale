// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public enum BrowserHTTPMethod: String, Sendable {
	case get = "GET"
	case post = "POST"
	case put = "PUT"
	case patch = "PATCH"
	case delete = "DELETE"
	case head = "HEAD"
	case options = "OPTIONS"
}

/// One HTTP header field. Request headers must have a token name and a value
/// without CR, LF or NUL; the client sets `Host`, `Connection`,
/// `Content-Length` and `Transfer-Encoding` itself and rejects them, and the
/// other connection-specific fields (`Keep-Alive`, `Proxy-Connection`, `TE`,
/// `Trailer`, `Upgrade`).
public struct BrowserHTTPHeader: Sendable, Equatable {
	public let name: String
	public let value: String

	public init(name: String, value: String) {
		self.name = name
		self.value = value
	}
}

public struct BrowserHTTPResponseHead: Sendable {
	public let status: Int
	public let headers: [BrowserHTTPHeader]

	public init(status: Int, headers: [BrowserHTTPHeader]) {
		self.status = status
		self.headers = headers
	}
}

/// Buffered convenience response. Streaming exchanges use BrowserNode.streamResponse.
public struct BrowserHTTPResponse: Sendable {
	public let status: Int
	/// The response's header fields in received order, for example `Location`
	/// on a redirect. Redirects are not followed.
	public let headers: [BrowserHTTPHeader]
	public let body: [UInt8]

	public init(status: Int, headers: [BrowserHTTPHeader] = [], body: [UInt8]) {
		self.status = status
		self.headers = headers
		self.body = body
	}
}
