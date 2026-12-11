// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys
package import NIOCore

/// Synchronous packet boundary, shared by the async driver, tests and fuzzing.
package enum PacketCodec {
	package static let maximumPacketSize = 64 << 10

	package enum Action: Sendable {
		case packet(ReceivedPacket)
		case pong(InlineArray<8, UInt8>)
		case ignore
	}

	package static func encode(
		to destination: NodePublicKey,
		payload: RawSpan,
		into output: inout ByteBuffer
	) throws(ClientError) {
		guard payload.byteCount <= maximumPacketSize else {
			throw .packetTooLarge(payload.byteCount)
		}
		do {
			try Codec.encode(
				type: .sendPacket,
				body: destination.bytes.bytes,
				extraPayload: payload,
				to: &output
			)
		} catch {
			throw .framing(error)
		}
	}

	/// Go drops short packets/pings and unknown types; Rust's packet API handles
	/// control traffic inline. ServerInfo authentication belongs to Client.
	package static func receive(_ frame: consuming RawFrame) -> Action {
		switch frame.header.type {
		case .recvPacket where frame.body.count >= 32:
			return .packet(ReceivedPacket(frame: frame))
		case .ping where frame.body.count >= 8:
			return .pong(InlineArray { frame.body[$0] })
		default:
			return .ignore
		}
	}
}
