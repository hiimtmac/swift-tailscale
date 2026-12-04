// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore

public enum ProxyProtocol: Sendable, CaseIterable {
	case socks5
	case httpConnect

	func failureReply(code: UInt8 = 1) -> ByteBuffer {
		switch self {
		// RFC 1928 reply: VER 5, REP, RSV, ATYP IPv4, BND.ADDR 0.0.0.0, BND.PORT 0.
		case .socks5: ByteBuffer(bytes: [5, code, 0, 1, 0, 0, 0, 0, 0, 0])
		case .httpConnect: Self.httpFailure(status: "502 Bad Gateway")
		}
	}

	static func httpFailure(status: String) -> ByteBuffer {
		let authentication = status.hasPrefix("407") ? "Proxy-Authenticate: Basic realm=\"tailscale\"\r\n" : ""
		return ByteBuffer(
			string: "HTTP/1.1 \(status)\r\n\(authentication)Content-Length: 0\r\nConnection: close\r\n\r\n"
		)
	}
}
