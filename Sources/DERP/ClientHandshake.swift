// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys
package import NIOCore

/// Single-owner, synchronous handshake progression. The later I/O driver owns writes/timeouts.
package struct ClientHandshake: ~Copyable {
	package enum Phase: Equatable, Sendable {
		case awaitingServerKey
		case awaitingClientInfo
		case clientInfoPending
		case readyToSend
		case authenticated
		case failed
	}

	private let keyPair: NodeKeyPair
	package private(set) var phase: Phase = .awaitingServerKey
	package private(set) var serverKey: DerpServerPublicKey?
	package private(set) var serverInfo: ServerInfoPayload?

	package init(keyPair: consuming NodeKeyPair) {
		self.keyPair = keyPair
	}

	package var canSend: Bool { phase == .readyToSend || phase == .authenticated }

	/// Validates the greeting header before the caller buffers its advertised body.
	/// Partial input is unconsumed; extensions after the 40-byte prefix are ignored.
	package mutating func receiveServerKey(
		from source: inout ByteBuffer,
		atEOF: Bool = false
	) throws(HandshakeError) -> Bool {
		do throws(HandshakeError) {
			guard phase == .awaitingServerKey else { throw .invalidState }
			if source.readableBytes >= Header.byteCount {
				let header = Header(validated: source.readableBytesSpan)
				// 40: magic and 32-byte key; 1024: Go recvServerKey frame limit (1 << 10).
				guard header.type == .serverKey, (40...1024).contains(header.length) else {
					throw .invalidGreeting
				}
			}
			guard let frame = try Self.frame(from: &source, atEOF: atEOF) else { return false }
			let body = frame.body
			// Go derp.Magic: "DERP" and the UTF-8 key emoji.
			let magic: InlineArray<8, UInt8> = [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91]
			for i in 0..<8 where body[i] != magic[i] { throw .invalidGreeting }
			let key = DerpServerPublicKey(bytes: InlineArray { body[8 + $0] })
			guard !key.isLowOrderX25519 else { throw .invalidGreeting }
			serverKey = key
			phase = .awaitingClientInfo
			return true
		} catch {
			fail()
			throw error
		}
	}

	/// Appends client info. Readiness requires the driver's successful write acknowledgement.
	package mutating func makeClientInfo(to destination: inout ByteBuffer) throws(HandshakeError) {
		do throws(HandshakeError) {
			guard phase == .awaitingClientInfo, let serverKey else { throw .invalidState }
			let nonce = NaClBox.nonce()
			let json = try ClientInfoPayload().encode()
			let ciphertext = try NaClBox.seal(
				json.span,
				nonce: nonce,
				peer: serverKey,
				key: keyPair.privateKey
			)
			var prefix = ByteBuffer()
			prefix.writeBytes(keyPair.publicKey.bytes.bytes)
			prefix.writeBytes(nonce.span.bytes)
			do {
				try Codec.encode(
					type: .clientInfo,
					body: prefix.readableBytesSpan,
					extraPayload: ciphertext.span.bytes,
					to: &destination
				)
			} catch {
				throw HandshakeError.framing(error)
			}
			phase = .clientInfoPending
		} catch {
			fail()
			throw error
		}
	}

	package mutating func clientInfoSent() throws(HandshakeError) {
		guard phase == .clientInfoPending else {
			fail()
			throw .invalidState
		}
		phase = .readyToSend
	}

	/// Dispatch server-info here; other relay messages belong to the driver's receive loop.
	/// Only authenticated and successfully decoded information becomes observable.
	package mutating func receiveServerInfo(
		from source: inout ByteBuffer,
		atEOF: Bool = false
	) throws(HandshakeError) -> ServerInfoPayload? {
		do throws(HandshakeError) {
			guard canSend, let serverKey else { throw .invalidState }
			if source.readableBytes >= Header.byteCount {
				let header = Header(validated: source.readableBytesSpan)
				// 40: 24-byte nonce and 16-byte Poly1305 tag.
				guard header.type == .serverInfo, header.length >= 40,
					header.length <= Codec.maximumReceivedBodyLength
				else { throw .invalidServerInfo }
			}
			guard let frame = try Self.frame(from: &source, atEOF: atEOF) else { return nil }
			let body = frame.body
			let nonce: NaClBox.Nonce = InlineArray { body[$0] }
			let json = try NaClBox.open(
				body.extracting(24...),
				nonce: nonce,
				peer: serverKey,
				key: keyPair.privateKey
			)
			let info = try ServerInfoPayload.decode(json.span)
			serverInfo = info
			phase = .authenticated
			return info
		} catch {
			fail()
			throw error
		}
	}

	/// The I/O owner calls this on cancellation or failed writes. Failed sessions cannot be reused.
	package mutating func fail() {
		phase = .failed
		serverInfo = nil
	}

	private static func frame(
		from source: inout ByteBuffer,
		atEOF: Bool
	) throws(HandshakeError) -> RawFrame? {
		let frame: RawFrame?
		do { frame = try Codec.decode(from: &source, atEOF: atEOF) } catch {
			throw .framing(error)
		}
		if frame == nil, atEOF { throw .unexpectedEOF }
		return frame
	}
}
