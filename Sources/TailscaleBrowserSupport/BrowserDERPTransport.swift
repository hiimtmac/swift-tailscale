// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Dataplane
import DERP
import Keys
import NIOCore
import Transport

enum BrowserDERPTransport {
	@MainActor
	static func read(
		_ socket: Int,
		into pending: inout ByteBuffer,
		idle: Bool = false
	) async throws(BrowserHostFailure) {
		let bytes = try await BrowserCoreHost.transport.read(socket, maximum: 1024, idle: idle)
		try requireBrowser(bytes.count > 0, "Premature DERP EOF")
		// One complete largest frame: the five-byte header plus the codec's body limit.
		let bound = DERP.Header.byteCount + Int(Codec.maximumReceivedBodyLength)
		try requireBrowser(pending.readableBytes + bytes.count <= bound, "DERP receive bound exceeded")
		pending.discardReadBytes()
		pending.writeBytes(bytes)
	}

	@MainActor
	static func write(
		_ socket: Int,
		_ bytes: ByteBuffer
	) async throws(BrowserHostFailure) {
		// This is an Swift-owned byte copy, never a Wasm view retained across await.
		try await BrowserCoreHost.transport.write(socket, bytes: Array(bytes.readableBytesView))
	}

	@MainActor
	static func authenticate(
		_ socket: Int,
		key: consuming NodeKeyPair
	) async throws(BrowserHostFailure) -> ByteBuffer {
		do {
			var handshake = ClientHandshake(keyPair: key)
			var pending = ByteBuffer()
			while try !handshake.receiveServerKey(from: &pending) {
				try await read(socket, into: &pending)
			}
			var info = ByteBuffer()
			try handshake.makeClientInfo(to: &info)
			try await write(socket, info)
			try handshake.clientInfoSent()
			while try handshake.receiveServerInfo(from: &pending) == nil {
				try await read(socket, into: &pending)
			}
			try requireBrowser(handshake.phase == .authenticated, "DERP server info was not authenticated")
			// Preserve coalesced and partial trailing frames for the packet reader.
			return pending
		} catch {
			throw BrowserHostFailure(message: String(describing: error))
		}
	}

	@MainActor
	static func receive(
		_ socket: Int,
		pending: inout ByteBuffer,
		from expectedSource: NodePublicKey,
	) async throws(BrowserHostFailure) -> [UInt8] {
		do {
			var controlFrames = 0
			while true {
				guard let frame = try Codec.decode(from: &pending) else {
					try await read(socket, into: &pending)
					continue
				}
				switch PacketCodec.receive(frame) {
				case .packet(let packet):
					try requireBrowser(packet.source == expectedSource, "DERP packet source mismatch")
					return (0..<packet.payload.count).map { packet.payload[$0] }
				case .pong(let payload):
					var pong = ByteBuffer()
					try Codec.encode(type: .pong, body: payload.span.bytes, to: &pong)
					try await write(socket, pong)
				case .ignore:
					break
				}
				controlFrames += 1
				try requireBrowser(controlFrames <= 64, "DERP control-frame bound exceeded")
			}
		} catch {
			throw BrowserHostFailure(message: String(describing: error))
		}
	}
}
