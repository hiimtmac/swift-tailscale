// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import DERP
package import Keys
package import NIOCore

/// One receive owner plus a shareable sender. Construct and use within
/// HTTPTransport.withConnection; its scope owns closure of the actual socket.
/// The caller supplies operation deadlines with an injected Clock and structured cancellation.
package struct Client: ~Copyable {
	private var input: NIOAsyncChannelInboundStream<ByteBuffer>.AsyncIterator
	private var buffered = ByteBuffer()
	private var handshake: ClientHandshake
	private var failure: ClientError?
	package let sender: PacketSender
	package var serverInfo: ServerInfoPayload? { handshake.serverInfo }

	private init(
		inbound: NIOAsyncChannelInboundStream<ByteBuffer>,
		outbound: NIOAsyncChannelOutboundWriter<ByteBuffer>,
		keyPair: consuming NodeKeyPair
	) {
		input = inbound.makeAsyncIterator()
		sender = PacketSender(writer: outbound)
		handshake = ClientHandshake(keyPair: keyPair)
	}

	/// Go permits sends as soon as client info is written. Server info is authenticated
	/// in receive(), preserving any bytes coalesced with the greeting.
	package static func connect(
		inbound: NIOAsyncChannelInboundStream<ByteBuffer>,
		outbound: NIOAsyncChannelOutboundWriter<ByteBuffer>,
		keyPair: consuming NodeKeyPair
	) async throws(ClientError) -> Client {
		var client = Client(inbound: inbound, outbound: outbound, keyPair: keyPair)
		do {
			while try !client.handshake.receiveServerKey(from: &client.buffered) {
				try await client.readMore()
			}
			var info = ByteBuffer()
			try client.handshake.makeClientInfo(to: &info)
			try await client.sender.write(info)
			try client.handshake.clientInfoSent()
			return client
		} catch {
			throw .wrapping(error)
		}
	}

	/// Returns only peer data. Keepalives, peer notifications and unknown controls
	/// are skipped; pings are acknowledged using the same serialized writer as sends.
	/// EOF, framing/authentication errors and cancellation permanently fail this receiver.
	package mutating func receive() async throws(ClientError) -> ReceivedPacket {
		if let failure { throw failure }
		do {
			while true {
				switch try await step() {
				case .packet(let packet): return packet
				case .progressed: continue
				case .needsInput: try await readMore()
				}
			}
		} catch {
			throw latchFailure(error)
		}
	}

	/// Returns every peer packet already decodable, waiting only when none is.
	/// Batching frames from one TLS read lets callers cross their actors once per
	/// read rather than once per packet.
	///
	/// A batch ends before a ping so its packets are not held while the pong is
	/// written, and a failure after a decoded packet is reported by the next call,
	/// matching Go's frame-at-a-time delivery.
	package mutating func receiveAvailable() async throws(ClientError) -> [ReceivedPacket] {
		if let failure { throw failure }
		var packets: [ReceivedPacket] = []
		do {
			while true {
				if !packets.isEmpty, nextFrameType == .ping { return packets }
				switch try await step() {
				case .packet(let packet): packets.append(packet)
				case .progressed: continue
				case .needsInput:
					if !packets.isEmpty { return packets }
					try await readMore()
				}
			}
		} catch {
			let error = latchFailure(error)
			if packets.isEmpty { throw error }
			return packets
		}
	}

	/// The type of the next buffered frame, once its header has arrived.
	private var nextFrameType: FrameType? {
		guard buffered.readableBytes >= Header.byteCount else { return nil }
		return Header(validated: buffered.readableBytesSpan).type
	}

	private enum Step {
		case packet(ReceivedPacket)
		case progressed
		case needsInput
	}

	/// Consume at most one buffered frame: authenticate server info, answer a ping
	/// on the shared writer, or surface a peer packet. Callers classify errors.
	private mutating func step() async throws(ClientError) -> Step {
		if Task.isCancelled { throw .cancelled }
		if nextFrameType == .serverInfo {
			do {
				return try handshake.receiveServerInfo(from: &buffered) != nil ? .progressed : .needsInput
			} catch {
				throw .handshake(error)
			}
		}
		let frame: RawFrame?
		do {
			frame = try Codec.decode(from: &buffered)
		} catch {
			throw .framing(error)
		}
		guard let frame else { return .needsInput }
		switch PacketCodec.receive(frame) {
		case .packet(let packet): return .packet(packet)
		case .pong(let payload): try await sender.pong(payload)
		case .ignore: break
		}
		return .progressed
	}

	/// Any receive failure permanently fails this receiver and its handshake.
	private mutating func latchFailure(_ error: ClientError) -> ClientError {
		let error = ClientError.wrapping(error)
		failure = error
		handshake.fail()
		return error
	}

	private mutating func readMore() async throws(ClientError) {
		do {
			guard let part = try await input.next(isolation: #isolation) else {
				try Task.checkCancellation()
				_ = try Codec.decode(from: &buffered, atEOF: true)
				throw ClientError.unexpectedEOF
			}
			// Reclaim consumed prefixes between reads. Retained packets stay valid through NIO CoW.
			if buffered.readableBytes == 0 {
				buffered = part
			} else {
				buffered.discardReadBytes()
				buffered.writeImmutableBuffer(part)
			}
		} catch {
			throw .wrapping(error)
		}
	}
}
