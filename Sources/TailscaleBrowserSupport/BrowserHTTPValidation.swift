// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

enum BrowserHTTPValidation {
	static func validate(
		hostname: String,
		path: String,
		bodyLength: Int?
	) throws(BrowserClientError) {
		guard BrowserPeerDirectory.validHostname(BrowserPeerDirectory.normalizedName(hostname)),
			path.hasPrefix("/"), !path.hasPrefix("//"), path.utf8.count <= 2048,
			// Visible ASCII (33...126) except '#' (35) and '\' (92).
			path.utf8.allSatisfy({ $0 >= 33 && $0 <= 126 && $0 != 35 && $0 != 92 }),
			bodyLength == nil || bodyLength! >= 0
		else { throw .invalidRequest }
	}

	/// Header fields the client frames itself, or that are connection-specific
	/// and meaningless on its one-request connections.
	static let reservedHeaders: Set<String> = [
		"host", "connection", "content-length", "transfer-encoding",
		"keep-alive", "proxy-connection", "te", "trailer", "upgrade",
	]
	/// About 16 KiB of request header fields, at most 100 of them.
	static let maximumHeaderBytes = 16_384
	static let maximumHeaderCount = 100

	static func validate(headers: [BrowserHTTPHeader]) throws(BrowserClientError) {
		guard headers.count <= maximumHeaderCount else { throw .invalidRequest }
		var bytes = 0
		for header in headers {
			bytes += header.name.utf8.count + header.value.utf8.count + 4
			guard bytes <= maximumHeaderBytes, !header.name.isEmpty,
				header.name.utf8.allSatisfy(isTokenByte),
				!reservedHeaders.contains(header.name.lowercased()),
				// RFC 9110 field-value: HTAB, SP, visible ASCII and obs-text.
				header.value.utf8.allSatisfy({ $0 == 9 || $0 >= 32 && $0 != 127 })
			else { throw .invalidRequest }
		}
	}

	/// RFC 9110 tchar: ALPHA, DIGIT and !#$%&'*+-.^_`|~.
	private static func isTokenByte(_ byte: UInt8) -> Bool {
		switch byte {
		case 48...57, 65...90, 97...122: true
		case 33, 35, 36, 37, 38, 39, 42, 43, 45, 46, 94, 95, 96, 124, 126: true
		default: false
		}
	}
}
