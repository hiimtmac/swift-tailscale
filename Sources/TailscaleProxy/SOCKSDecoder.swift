// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore

/// RFC 1928/1929 request decoding. ``LocalProxy`` requires password
/// authentication and CONNECT (ProxyProtocols article). A Go-compatible SOCKS5
/// server can share this parser through the adapter SPI with no authentication
/// and UDP ASSOCIATE, as Go's net/socks5 serves.
@_spi(AdapterSupport) public struct SOCKSDecoder: ByteToMessageDecoder {
	public typealias InboundOut = ProxyMessage

	/// How clients authenticate; the managed proxy always uses `.password`.
	public enum Authentication: Sendable {
		case password(ProxyCredentials)
		case none
	}

	enum Phase { case greeting, authentication, request, tunnel, rejected }
	let authentication: Authentication
	let allowsUDPAssociate: Bool
	var phase = Phase.greeting

	init(credentials: ProxyCredentials) {
		self.init(authentication: .password(credentials), allowsUDPAssociate: false)
	}

	/// `allowsUDPAssociate` decodes UDP ASSOCIATE requests as ``ProxyMessage/associate(_:)``;
	/// otherwise they are rejected as unsupported commands.
	public init(authentication: Authentication, allowsUDPAssociate: Bool) {
		self.authentication = authentication
		self.allowsUDPAssociate = allowsUDPAssociate
	}

	public mutating func decode(
		context: ChannelHandlerContext,
		buffer: inout ByteBuffer
	) throws(any Error) -> DecodingState {
		let start = buffer.readerIndex
		let bytes = buffer.readableBytes
		func byte(_ offset: Int) -> UInt8 {
			buffer.getInteger(at: start + offset)!
		}
		let message: ProxyMessage
		switch phase {
		case .greeting:
			guard bytes >= 2 else { return .needMoreData }
			let count = Int(byte(1))
			guard bytes >= 2 + count else { return .needMoreData }
			let method: UInt8
			// RFC 1928 methods: 0 none, 2 username/password (RFC 1929); 255 rejects every offer.
			if case .password = authentication { method = 2 } else { method = 0 }
			let accepted = byte(0) == 5 && (0..<count).contains { byte(2 + $0) == method }
			buffer.moveReaderIndex(forwardBy: 2 + count)
			phase = accepted ? (method == 2 ? .authentication : .request) : .rejected
			message = accepted ? .reply(ByteBuffer(bytes: [5, method])) : .reject(ByteBuffer(bytes: [5, 255]))
		case .authentication:
			guard case .password(let credentials) = authentication else { preconditionFailure("no password phase") }
			guard bytes >= 2 else { return .needMoreData }
			let userCount = Int(byte(1))
			guard bytes >= 3 + userCount else { return .needMoreData }
			let passwordCount = Int(byte(2 + userCount))
			guard bytes >= 3 + userCount + passwordCount else { return .needMoreData }
			let matched = credentials.accepts(
				username: buffer.getBytes(at: start + 2, length: userCount)!,
				password: buffer.getBytes(at: start + 3 + userCount, length: passwordCount)!
			)
			let accepted = matched && byte(0) == 1 && userCount > 0 && passwordCount > 0
			buffer.moveReaderIndex(forwardBy: 3 + userCount + passwordCount)
			phase = accepted ? .request : .rejected
			message = accepted ? .reply(ByteBuffer(bytes: [1, 0])) : .reject(ByteBuffer(bytes: [1, 1]))
		case .request:
			guard bytes >= 4 else { return .needMoreData }
			// RFC 1928 request: VER 5, CMD (1 CONNECT, 3 UDP ASSOCIATE), RSV 0, then ATYP.
			if byte(0) != 5 || byte(2) != 0 {
				phase = .rejected
				message = .reject(ProxyProtocol.socks5.failureReply())
			} else if byte(1) != 1, !(byte(1) == 3 && allowsUDPAssociate) {
				phase = .rejected
				message = .reject(ProxyProtocol.socks5.failureReply(code: 7))
			} else {
				let associate = byte(1) == 3
				let host: String
				let length: Int
				// ATYP 1 IPv4, 3 length-prefixed domain name, 4 IPv6; a 2-byte port follows.
				switch byte(3) {
				case 1:
					length = 10
					guard bytes >= length else { return .needMoreData }
					host = (4..<8).map { String(byte($0)) }.joined(separator: ".")
				case 4:
					length = 22
					guard bytes >= length else { return .needMoreData }
					host = stride(from: 4, to: 20, by: 2).map {
						String(UInt16(byte($0)) << 8 | UInt16(byte($0 + 1)), radix: 16)
					}.joined(separator: ":")
				case 3:
					guard bytes >= 5 else { return .needMoreData }
					length = 7 + Int(byte(4))
					guard bytes >= length else { return .needMoreData }
					let name = buffer.getBytes(at: start + 5, length: Int(byte(4)))!
					guard !name.isEmpty, name.allSatisfy({ $0 > 32 && $0 < 127 }) else {
						phase = .rejected
						context.fireChannelRead(wrapInboundOut(.reject(ProxyProtocol.socks5.failureReply())))
						return .continue
					}
					host = String(decoding: name, as: UTF8.self)
				default:
					phase = .rejected
					context.fireChannelRead(wrapInboundOut(.reject(ProxyProtocol.socks5.failureReply(code: 8))))
					return .continue
				}
				let port = UInt16(byte(length - 2)) << 8 | UInt16(byte(length - 1))
				buffer.moveReaderIndex(forwardBy: length)
				// UDP ASSOCIATE names where the client will send from, often 0.0.0.0:0;
				// Go ignores it, and only CONNECT needs a destination port.
				if associate {
					phase = .tunnel
					message = .associate(.init(host: host, port: port))
				} else {
					phase = port == 0 ? .rejected : .tunnel
					message =
						port == 0
						? .reject(ProxyProtocol.socks5.failureReply()) : .connect(.init(host: host, port: port))
				}
			}
		case .tunnel:
			guard bytes > 0 else { return .needMoreData }
			message = .bytes(buffer.readSlice(length: min(bytes, 16_384))!)
		case .rejected:
			buffer.moveReaderIndex(to: buffer.writerIndex)
			return .needMoreData
		}
		context.fireChannelRead(wrapInboundOut(message))
		return .continue
	}
}
