// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterpart: tailscale.com v1.106.3 feature/c2n/c2n.go (`answerC2NPing`),
// which reads the ping payload with net/http `ReadRequest`.
package import NIOHTTP1
import PlatformFoundation

/// A control-to-node (c2n) request: the HTTP/1.1 request control serializes
/// into a `PingRequest` payload, parsed as Go's `http.ReadRequest` reads it.
///
/// The request line must have a method token, an origin-form (`/path?query`)
/// or absolute-form target, and an `HTTP/x.y` version. The body is read with
/// chunked transfer coding when `Transfer-Encoding` is `chunked`, else by
/// `Content-Length`; a request with neither has no body, and other transfer
/// codings are refused as in Go. Lines may end in CRLF or a bare LF.
///
/// Go reads the body as the handler consumes it, so a body shorter than its
/// declared length, or a malformed chunked body, reaches the handler as the
/// bytes before the failure followed by a read error. Go's handlers read
/// bodies to the end and ignore that error; this parser gives them the same
/// bytes.
package struct C2NRequest: Sendable, Equatable {
	package var method: String
	/// The decoded path, which handlers are matched on.
	package var path: String
	/// The percent-encoded query, without `?`, or nil when absent.
	package var query: String?
	package var headers: HTTPHeaders
	package var body: [UInt8]

	package init(
		method: String,
		path: String,
		query: String? = nil,
		headers: HTTPHeaders = [:],
		body: [UInt8] = []
	) {
		self.method = method
		self.path = path
		self.query = query
		self.headers = headers
		self.body = body
	}

	/// Go's default handler deadline when the request names none.
	package static let defaultHandlerTimeout = Duration.seconds(60)

	/// The handler's deadline from `C2n-Handler-Timeout`, a Go duration such as
	/// `30s`. As in Go, which ignores the parse error, an invalid value gives
	/// zero, so the handler's deadline has already passed.
	package var handlerTimeout: Duration {
		guard let value = headers.first(name: "C2n-Handler-Timeout"), !value.isEmpty else {
			return Self.defaultHandlerTimeout
		}
		return GoDuration.parse(value) ?? .zero
	}

	package init(parsing bytes: [UInt8]) throws(C2NRequestError) {
		var reader = Reader(bytes: bytes)
		let line = try reader.line()
		let parts = line.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: false)
		guard parts.count == 3 else { throw .malformedRequestLine }
		let method = String(parts[0])
		guard !method.isEmpty, method.utf8.allSatisfy(Self.isTokenByte) else { throw .malformedRequestLine }
		guard Self.isVersion(parts[2]) else { throw .malformedRequestLine }
		let target = String(parts[1])
		guard target.hasPrefix("/") || target.contains("://"), let components = URLComponents(string: target)
		else { throw .malformedRequestLine }
		var headers = HTTPHeaders()
		while true {
			let field = try reader.line()
			if field.isEmpty { break }
			// Go refuses a request whose header begins with whitespace and any line without a colon.
			guard let colon = field.firstIndex(of: ":"), field.first != " ", field.first != "\t" else {
				throw .malformedHeader
			}
			// Go keeps a field whose name is not a token, under its name as written.
			let name = field[..<colon]
			guard !name.isEmpty else { throw .malformedHeader }
			headers.add(name: String(name), value: Self.trimmingWhitespace(field[field.index(after: colon)...]))
		}
		let body: [UInt8]
		let codings = headers[canonicalForm: "Transfer-Encoding"]
		if !codings.isEmpty {
			guard codings.count == 1, codings[0].lowercased() == "chunked" else { throw .unsupportedTransferEncoding }
			body = reader.chunkedBody()
		} else {
			let lengths = Set(headers[canonicalForm: "Content-Length"].map { Self.trimmingWhitespace($0) })
			if lengths.isEmpty {
				body = []
			} else {
				guard lengths.count == 1, let text = lengths.first, !text.isEmpty, text.utf8.allSatisfy(Self.isDigit),
					let length = Int(text)
				else { throw .malformedContentLength }
				body = reader.take(upTo: length)
			}
		}
		self.init(
			method: method,
			path: components.path.isEmpty ? "/" : components.path,
			query: components.percentEncodedQuery,
			headers: headers,
			body: body
		)
	}

	/// RFC 9110 `tchar`, Go's `httpguts.IsTokenRune`.
	private static func isTokenByte(_ byte: UInt8) -> Bool {
		switch byte {
		case UInt8(ascii: "a")...UInt8(ascii: "z"), UInt8(ascii: "A")...UInt8(ascii: "Z"),
			UInt8(ascii: "0")...UInt8(ascii: "9"):
			true
		default: Array("!#$%&'*+-.^_`|~".utf8).contains(byte)
		}
	}

	/// Without leading and trailing spaces and tabs, as textproto trims values.
	fileprivate static func trimmingWhitespace(_ text: Substring) -> String {
		let isWhitespace: (Character) -> Bool = { $0 == " " || $0 == "\t" }
		guard let first = text.firstIndex(where: { !isWhitespace($0) }),
			let last = text.lastIndex(where: { !isWhitespace($0) })
		else { return "" }
		return String(text[first...last])
	}

	private static func isDigit(_ byte: UInt8) -> Bool {
		byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9")
	}

	/// Go's `ParseHTTPVersion`: `HTTP/` and one digit on each side of the dot.
	private static func isVersion(_ text: Substring) -> Bool {
		let bytes = Array(text.utf8)
		return bytes.count == 8 && bytes.starts(with: Array("HTTP/".utf8)) && isDigit(bytes[5])
			&& bytes[6] == UInt8(ascii: ".") && isDigit(bytes[7])
	}

	private struct Reader {
		let bytes: [UInt8]
		var offset = 0

		/// The next line without its LF and an optional CR before it.
		mutating func line() throws(C2NRequestError) -> String {
			guard let end = bytes[offset...].firstIndex(of: UInt8(ascii: "\n")) else { throw .truncated }
			var last = end
			if last > offset, bytes[last - 1] == UInt8(ascii: "\r") { last -= 1 }
			let text = String(decoding: bytes[offset..<last], as: UTF8.self)
			offset = end + 1
			return text
		}

		/// Up to `count` bytes: fewer when the payload ends first.
		mutating func take(upTo count: Int) -> [UInt8] {
			let end = offset + min(count, bytes.count - offset)
			defer { offset = end }
			return Array(bytes[offset..<end])
		}

		/// RFC 9112 chunked coding: hexadecimal sizes with optional extensions,
		/// then a zero-size chunk and optional trailers, which are discarded.
		/// A malformed or truncated coding ends the body after the bytes read so far.
		mutating func chunkedBody() -> [UInt8] {
			var body: [UInt8] = []
			do throws(C2NRequestError) {
				while true {
					let line = try line()
					let size = C2NRequest.trimmingWhitespace(line.prefix { $0 != ";" })
					guard !size.isEmpty, size.count <= 16, let count = Int(size, radix: 16) else { return body }
					if count == 0 { return body }
					body += take(upTo: count)
					guard try self.line().isEmpty else { return body }
				}
			} catch {
				return body
			}
		}
	}
}

package enum C2NRequestError: Error, Equatable {
	case truncated
	case malformedRequestLine
	case malformedHeader
	case malformedContentLength
	case unsupportedTransferEncoding
}
