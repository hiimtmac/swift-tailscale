// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore
public import Tailscale

/// RFC 1928 replies, shared with other SOCKS servers through the adapter SPI.
@_spi(AdapterSupport) public enum SOCKSReply {
	/// A success reply naming the bound endpoint.
	public static func success(bound endpoint: SocketEndpoint) -> ByteBuffer {
		var reply = ByteBuffer(bytes: [5, 0, 0])
		reply.writeInteger(UInt8(endpoint.address.isIPv4 ? 1 : 4))
		for index in 0..<endpoint.address.byteCount { reply.writeInteger(endpoint.address[byte: index]) }
		reply.writeInteger(endpoint.port)
		return reply
	}

	/// A failure reply with an IPv4 0.0.0.0:0 bound address; 1 is general failure,
	/// 7 command not supported and 8 address type not supported.
	public static func failure(code: UInt8 = 1) -> ByteBuffer {
		ProxyProtocol.socks5.failureReply(code: code)
	}
}
