// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterpart: tailscale.com v1.106.3 feature/c2n/c2n.go, which records the
// handler's response (`tempfork/httprec`) and posts `Response.Write` output.
package import NIOHTTP1

/// A c2n handler's response, serialized as the HTTP/1.1 response that the
/// node posts back to control.
///
/// Go's recorder omits `Content-Length` and ends the body at end of stream;
/// this one always states the length, which Go's `http.ReadResponse` reads
/// the same way. Go also sniffs a `Content-Type` for a handler that sets
/// none; handlers here set theirs explicitly when it matters.
package struct C2NResponse: Sendable, Equatable {
	package var status: Int
	package var headers: HTTPHeaders
	package var body: [UInt8]

	package init(
		status: Int = 200,
		headers: HTTPHeaders = [:],
		body: [UInt8] = []
	) {
		self.status = status
		self.headers = headers
		self.body = body
	}

	/// Go's `http.Error`: the message and a newline as plain text.
	package static func error(
		_ message: String,
		status: Int
	) -> Self {
		Self(
			status: status,
			headers: HTTPHeaders([("Content-Type", "text/plain; charset=utf-8"), ("X-Content-Type-Options", "nosniff")]
			),
			body: Array((message + "\n").utf8)
		)
	}

	/// The status line, the headers with an exact `Content-Length`, and the body.
	package var serialized: [UInt8] {
		let reason = HTTPResponseStatus(statusCode: status).reasonPhrase
		var text = "HTTP/1.1 \(status) \(reason)\r\n"
		for (name, value) in headers where name.lowercased() != "content-length" {
			text += "\(name): \(value)\r\n"
		}
		text += "Content-Length: \(body.count)\r\n\r\n"
		return Array(text.utf8) + body
	}
}
